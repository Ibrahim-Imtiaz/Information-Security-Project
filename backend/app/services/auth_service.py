from datetime import timedelta
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, ConflictError, NotFoundError
from app.core.security import (
    generate_opaque_token,
    hash_password,
    hash_token,
    needs_rehash,
    utc_now,
    verify_password,
)
from app.models.entities import User, UserSession
from app.models.enums import AuditOutcome, UserRole
from app.repositories.user_repo import SessionRepository, UserRepository
from app.schemas.auth import UserCreate, UserUpdate
from app.services.audit_service import AuditService


class AuthService:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.settings = get_settings()
        self.users = UserRepository(db)
        self.sessions = SessionRepository(db)
        self.audit = AuditService(db)

    def authenticate_and_create_session(
        self,
        *,
        username: str,
        password: str,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> tuple[User, UserSession, str]:
        user = self.users.get_by_username(username)
        now = utc_now()

        if user is None:
            self.audit.record(
                actor=f"anonymous:{username}",
                actor_role=None,
                action="AUTH_LOGIN",
                resource_type="user_session",
                resource_id=None,
                outcome=AuditOutcome.FAILURE,
                metadata={"reason": "unknown_user"},
            )
            self.db.commit()
            raise AuthenticationError(code="INVALID_CREDENTIALS", message="Invalid username or password.")

        if not user.is_active:
            self.audit.record(
                actor=f"user:{user.id}:{user.username}",
                actor_role=user.role.value,
                action="AUTH_LOGIN",
                resource_type="user_session",
                resource_id=user.id,
                outcome=AuditOutcome.DENIED,
                metadata={"reason": "inactive_account"},
            )
            self.db.commit()
            raise AuthenticationError(code="ACCOUNT_DISABLED", message="Account is disabled.")

        if user.locked_until is not None:
            locked_until = user.locked_until
            if locked_until.tzinfo is None:
                from datetime import timezone
                locked_until = locked_until.replace(tzinfo=timezone.utc)
            if locked_until > now:
                self.audit.record(
                    actor=f"user:{user.id}:{user.username}",
                    actor_role=user.role.value,
                    action="AUTH_LOGIN",
                    resource_type="user_session",
                    resource_id=user.id,
                    outcome=AuditOutcome.DENIED,
                    metadata={"reason": "account_locked"},
                )
                self.db.commit()
                raise AuthenticationError(
                    code="ACCOUNT_LOCKED",
                    message="Account temporarily locked due to repeated failed login attempts.",
                )

        if not verify_password(password, user.password_hash):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= self.settings.account_lockout_threshold:
                user.locked_until = now + timedelta(minutes=self.settings.account_lockout_minutes)
            self.audit.record(
                actor=f"user:{user.id}:{user.username}",
                actor_role=user.role.value,
                action="AUTH_LOGIN",
                resource_type="user_session",
                resource_id=user.id,
                outcome=AuditOutcome.FAILURE,
                metadata={"failed_attempts": user.failed_login_attempts},
            )
            self.db.commit()
            raise AuthenticationError(code="INVALID_CREDENTIALS", message="Invalid username or password.")

        # Successful verification: reset failure counters and upgrade hash if needed
        user.failed_login_attempts = 0
        user.locked_until = None
        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(password)

        raw_token = generate_opaque_token()
        csrf_token = generate_opaque_token()
        expires_at = now + timedelta(minutes=self.settings.session_ttl_minutes)

        session_obj = UserSession(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            csrf_token=csrf_token,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=(user_agent or "")[:255] or None,
        )
        self.sessions.create(session_obj)

        self.audit.record(
            actor=f"user:{user.id}:{user.username}",
            actor_role=user.role.value,
            action="AUTH_LOGIN",
            resource_type="user_session",
            resource_id=session_obj.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"ip_address": ip_address},
        )
        self.db.commit()
        self.db.refresh(user)
        self.db.refresh(session_obj)
        return user, session_obj, raw_token

    def logout(self, user: User, session_obj: UserSession) -> None:
        self.sessions.revoke(session_obj)
        self.audit.record(
            actor=f"user:{user.id}:{user.username}",
            actor_role=user.role.value,
            action="AUTH_LOGOUT",
            resource_type="user_session",
            resource_id=session_obj.id,
            outcome=AuditOutcome.SUCCESS,
        )
        self.db.commit()

    def create_user(self, payload: UserCreate, actor: Optional[User] = None) -> User:
        if self.users.get_by_username(payload.username):
            raise ConflictError(code="USERNAME_EXISTS", message="Username is already registered.")
        if self.users.get_by_email(payload.email):
            raise ConflictError(code="EMAIL_EXISTS", message="Email address is already registered.")

        user = User(
            username=payload.username,
            email=str(payload.email).lower(),
            password_hash=hash_password(payload.password),
            role=payload.role,
            is_active=True,
        )
        self.users.create(user)

        actor_label = f"user:{actor.id}:{actor.username}" if actor else "cli:setup"
        actor_role = actor.role.value if actor else "SYSTEM"
        self.audit.record(
            actor=actor_label,
            actor_role=actor_role,
            action="USER_CREATED",
            resource_type="user",
            resource_id=user.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"created_username": user.username, "role": user.role.value},
        )
        self.db.commit()
        self.db.refresh(user)
        return user

    def update_user(self, user_id: str, payload: UserUpdate, actor: User) -> User:
        target = self.users.get_by_id(user_id)
        if target is None:
            raise NotFoundError(code="USER_NOT_FOUND", message="User not found.")

        changes: dict[str, dict[str, object]] = {}
        if payload.role is not None and payload.role != target.role:
            changes["role"] = {"from": target.role.value, "to": payload.role.value}
            target.role = payload.role
        if payload.is_active is not None and payload.is_active != target.is_active:
            changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
            target.is_active = payload.is_active
            if not payload.is_active:
                self.sessions.revoke_all_for_user(target.id)

        self.audit.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="USER_UPDATED",
            resource_type="user",
            resource_id=target.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"changes": changes},
        )
        self.db.commit()
        self.db.refresh(target)
        return target
