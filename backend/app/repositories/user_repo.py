from datetime import datetime
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.entities import User, UserSession


class UserRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, user_id: str) -> Optional[User]:
        return self.db.scalar(select(User).where(User.id == user_id))

    def get_by_username(self, username: str) -> Optional[User]:
        return self.db.scalar(select(User).where(User.username == username))

    def get_by_email(self, email: str) -> Optional[User]:
        return self.db.scalar(select(User).where(User.email == email))

    def list_users(self, limit: int = 100, offset: int = 0) -> list[User]:
        stmt = select(User).order_by(User.created_at.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt).all())

    def create(self, user: User) -> User:
        self.db.add(user)
        self.db.flush()
        return user


class SessionRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, session_obj: UserSession) -> UserSession:
        self.db.add(session_obj)
        self.db.flush()
        return session_obj

    def get_active_by_token_hash(self, token_hash: str) -> Optional[UserSession]:
        now = utc_now()
        stmt = select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        return self.db.scalar(stmt)

    def revoke(self, session_obj: UserSession, when: Optional[datetime] = None) -> None:
        session_obj.revoked_at = when or utc_now()
        self.db.flush()

    def revoke_all_for_user(self, user_id: str) -> None:
        now = utc_now()
        stmt = select(UserSession).where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
        for sess in self.db.scalars(stmt).all():
            sess.revoked_at = now
        self.db.flush()
