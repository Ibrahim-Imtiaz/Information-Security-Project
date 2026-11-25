from sqlalchemy.orm import Session

from app.core.exceptions import AppError, ConflictError, NotFoundError
from app.models.entities import Playbook, User
from app.models.enums import AuditOutcome
from app.repositories.alert_repo import CaseRepository
from app.repositories.playbook_repo import ConfigRepository, PlaybookRepository
from app.schemas.playbook import PlaybookCreate, PlaybookUpdate, PlaybookValidationResult
from app.security_engine.playbook_executor import PlaybookExecutor, validate_playbook_configuration
from app.services.audit_service import AuditService

DEFAULT_PLAYBOOKS: list[dict] = [
    {
        "name": "phishing-triage-and-contain",
        "description": "Analyzes suspected phishing emails, checks sender domain reputation, requests human approval, and simulates account suspension.",
        "enabled": True,
        "configuration": {
            "trigger_alert_types": ["phishing_suspected", "phishing"],
            "min_severity": "LOW",
            "max_retries": 1,
            "steps": [
                {"name": "Analyze Phishing Alert", "step_type": "analyze_alert", "enabled": True},
                {"name": "Extract Email & URL IOCs", "step_type": "extract_indicators", "enabled": True},
                {"name": "Check Sender Domain Reputation", "step_type": "check_domain_reputation", "enabled": True},
                {"name": "Correlate Related Phishing Events", "step_type": "correlate_related_events", "enabled": True},
                {
                    "name": "Request Approval for Account Suspension",
                    "step_type": "request_human_approval",
                    "enabled": True,
                    "requires_approval": True,
                    "parameters": {"action": "simulate_account_suspension"},
                },
                {
                    "name": "Simulate Target Account Suspension",
                    "step_type": "simulate_account_suspension",
                    "enabled": True,
                    "requires_approval": True,
                    "rollback_action": "restore_simulated_account",
                },
                {"name": "Generate Investigation Summary", "step_type": "generate_investigation_summary", "enabled": True},
            ],
        },
    },
    {
        "name": "brute-force-ip-containment",
        "description": "Investigates credential brute-force bursts, enriches source IP reputation, pauses for approval, and simulates IP block.",
        "enabled": True,
        "configuration": {
            "trigger_alert_types": ["brute_force_login", "brute_force"],
            "min_severity": "MEDIUM",
            "max_retries": 2,
            "steps": [
                {"name": "Analyze Brute-Force Alert", "step_type": "analyze_alert", "enabled": True},
                {"name": "Extract Source IP & Account", "step_type": "extract_indicators", "enabled": True},
                {
                    "name": "Check Source IP Reputation",
                    "step_type": "check_ip_reputation",
                    "enabled": True,
                    "failure_behavior": "RETRY",
                    "max_retries": 2,
                },
                {"name": "Correlate Related Auth Failures", "step_type": "correlate_related_events", "enabled": True},
                {
                    "name": "Request Approval for IP Block",
                    "step_type": "request_human_approval",
                    "enabled": True,
                    "requires_approval": True,
                    "parameters": {"action": "simulate_ip_block"},
                },
                {
                    "name": "Simulate Edge IP Block",
                    "step_type": "simulate_ip_block",
                    "enabled": True,
                    "requires_approval": True,
                    "rollback_action": "remove_simulated_ip_block",
                },
                {"name": "Generate Investigation Summary", "step_type": "generate_investigation_summary", "enabled": True},
            ],
        },
    },
    {
        "name": "malware-hash-response",
        "description": "Checks observed file hash against local mock hash intelligence and suspends impacted simulated account upon approval.",
        "enabled": True,
        "configuration": {
            "trigger_alert_types": ["malware_hash_match", "malware"],
            "min_severity": "MEDIUM",
            "max_retries": 1,
            "steps": [
                {"name": "Analyze Malware Alert", "step_type": "analyze_alert", "enabled": True},
                {"name": "Extract File Hash & Hostname", "step_type": "extract_indicators", "enabled": True},
                {"name": "Check Malware Hash Fixture", "step_type": "check_malware_hash", "enabled": True},
                {
                    "name": "Simulate Compromised Account Suspension",
                    "step_type": "simulate_account_suspension",
                    "enabled": True,
                    "requires_approval": True,
                    "rollback_action": "restore_simulated_account",
                },
                {"name": "Generate Investigation Summary", "step_type": "generate_investigation_summary", "enabled": True},
            ],
        },
    },
    {
        "name": "scanner-false-positive-triage",
        "description": "Verifies port scan alerts against authorized internal scanner fixtures without containment.",
        "enabled": True,
        "configuration": {
            "trigger_alert_types": ["port_scan_detected", "false_positive"],
            "min_severity": "LOW",
            "max_retries": 0,
            "steps": [
                {"name": "Analyze Scanner Alert", "step_type": "analyze_alert", "enabled": True},
                {"name": "Extract Scanner IP", "step_type": "extract_indicators", "enabled": True},
                {"name": "Check Scanner IP Reputation", "step_type": "check_ip_reputation", "enabled": True},
                {"name": "Generate Triage Summary", "step_type": "generate_investigation_summary", "enabled": True},
            ],
        },
    },
    {
        "name": "resilience-step-failure-probe",
        "description": "Demonstrates retry & failure handling for simulated unreachable enrichment targets.",
        "enabled": True,
        "configuration": {
            "trigger_alert_types": ["simulated_step_failure"],
            "min_severity": "LOW",
            "max_retries": 2,
            "steps": [
                {"name": "Analyze Probe Alert", "step_type": "analyze_alert", "enabled": True},
                {
                    "name": "Check Unreachable IP With Retries",
                    "step_type": "check_ip_reputation",
                    "enabled": True,
                    "failure_behavior": "RETRY",
                    "max_retries": 2,
                },
                {"name": "Generate Summary", "step_type": "generate_investigation_summary", "enabled": True},
            ],
        },
    },
    {
        "name": "critical-privilege-escalation",
        "description": "Handles critical anomalous admin activity requiring human approval before simulated IP containment.",
        "enabled": True,
        "configuration": {
            "trigger_alert_types": ["suspicious_admin_activity", "unauthorized_access", "suspicious_login"],
            "min_severity": "MEDIUM",
            "max_retries": 1,
            "steps": [
                {"name": "Analyze Access Anomaly", "step_type": "analyze_alert", "enabled": True},
                {"name": "Extract Source & Principal", "step_type": "extract_indicators", "enabled": True},
                {"name": "Check Source IP Reputation", "step_type": "check_ip_reputation", "enabled": True},
                {"name": "Correlate Related Access Events", "step_type": "correlate_related_events", "enabled": True},
                {
                    "name": "Simulate Source IP Block",
                    "step_type": "simulate_ip_block",
                    "enabled": True,
                    "requires_approval": True,
                    "rollback_action": "remove_simulated_ip_block",
                },
                {"name": "Generate Investigation Summary", "step_type": "generate_investigation_summary", "enabled": True},
            ],
        },
    },
]


def seed_default_playbooks(db: Session) -> None:
    repo = PlaybookRepository(db)
    if repo.list_playbooks():
        return
    for item in DEFAULT_PLAYBOOKS:
        pb = Playbook(
            name=item["name"],
            description=item["description"],
            version=1,
            enabled=item["enabled"],
            configuration=item["configuration"],
        )
        repo.create(pb)
    db.commit()


class PlaybookService:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = PlaybookRepository(db)
        self.configs = ConfigRepository(db)
        self.cases = CaseRepository(db)
        self.audit = AuditService(db)

    def validate(self, config_dict: dict) -> PlaybookValidationResult:
        return validate_playbook_configuration(config_dict)

    def create_playbook(self, payload: PlaybookCreate, actor: User) -> Playbook:
        existing_max = self.repo.get_max_version(payload.name)
        if existing_max > 0:
            raise ConflictError(
                code="PLAYBOOK_EXISTS",
                message=f"Playbook '{payload.name}' already exists; update it to create a new version.",
            )
        config_dict = payload.configuration.model_dump(mode="json")
        validation = validate_playbook_configuration(config_dict)
        if not validation.valid:
            raise AppError(code="INVALID_PLAYBOOK_CONFIG", message="; ".join(validation.errors), status_code=422)

        pb = Playbook(
            name=payload.name,
            description=payload.description,
            version=1,
            enabled=payload.enabled,
            configuration=config_dict,
        )
        self.repo.create(pb)
        self.configs.record_history(
            changed_by_id=actor.id,
            setting_name=f"playbook:{pb.name}",
            previous_value=None,
            new_value={"version": 1, "enabled": pb.enabled, "description": pb.description, "configuration": config_dict},
        )
        self.audit.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="PLAYBOOK_CREATED",
            resource_type="playbook",
            resource_id=pb.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"name": pb.name, "version": pb.version},
        )
        self.db.commit()
        self.db.refresh(pb)
        return pb

    def update_playbook_version(self, playbook_id: str, payload: PlaybookUpdate, actor: User) -> Playbook:
        current = self.repo.get_by_id(playbook_id)
        if current is None:
            raise NotFoundError(code="PLAYBOOK_NOT_FOUND", message="Playbook not found.")

        next_version = self.repo.get_max_version(current.name) + 1
        new_config = (
            payload.configuration.model_dump(mode="json")
            if payload.configuration is not None
            else current.configuration
        )
        validation = validate_playbook_configuration(new_config)
        if not validation.valid:
            raise AppError(code="INVALID_PLAYBOOK_CONFIG", message="; ".join(validation.errors), status_code=422)

        new_pb = Playbook(
            name=current.name,
            description=payload.description if payload.description is not None else current.description,
            version=next_version,
            enabled=payload.enabled if payload.enabled is not None else current.enabled,
            configuration=new_config,
        )
        self.repo.create(new_pb)

        self.configs.record_history(
            changed_by_id=actor.id,
            setting_name=f"playbook:{current.name}",
            previous_value={
                "playbook_id": current.id,
                "version": current.version,
                "enabled": current.enabled,
                "description": current.description,
                "configuration": current.configuration,
            },
            new_value={
                "playbook_id": new_pb.id,
                "version": new_pb.version,
                "enabled": new_pb.enabled,
                "description": new_pb.description,
                "configuration": new_pb.configuration,
            },
        )
        self.audit.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="PLAYBOOK_VERSION_CREATED",
            resource_type="playbook",
            resource_id=new_pb.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"name": new_pb.name, "previous_version": current.version, "new_version": new_pb.version},
        )
        self.db.commit()
        self.db.refresh(new_pb)
        return new_pb

    def toggle_enabled(self, playbook_id: str, enabled: bool, actor: User) -> Playbook:
        pb = self.repo.get_by_id(playbook_id)
        if pb is None:
            raise NotFoundError(code="PLAYBOOK_NOT_FOUND", message="Playbook not found.")
        prev = pb.enabled
        versions = [item for item in self.repo.list_playbooks() if item.name == pb.name]
        for version in versions:
            version.enabled = enabled and version.id == pb.id
        self.configs.record_history(
            changed_by_id=actor.id,
            setting_name=f"playbook:{pb.name}:v{pb.version}:enabled",
            previous_value={"enabled": prev},
            new_value={"enabled": enabled},
        )
        self.audit.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="PLAYBOOK_TOGGLED",
            resource_type="playbook",
            resource_id=pb.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"name": pb.name, "version": pb.version, "enabled": enabled},
        )
        self.db.commit()
        self.db.refresh(pb)
        return pb

    def restore_playbook_from_history(self, history_id: str, actor: User) -> Playbook:
        history = self.configs.get_history_by_id(history_id)
        if history is None or not history.setting_name.startswith("playbook:") or not history.previous_value:
            raise NotFoundError(
                code="REVERSIBLE_CONFIG_NOT_FOUND",
                message="Reversible playbook configuration history entry not found.",
            )
        prev = history.previous_value
        pb_name = history.setting_name.split(":", 2)[1]
        latest = self.repo.get_latest_by_name(pb_name)
        if latest is None or "configuration" not in prev:
            raise AppError(
                code="CONFIG_NOT_RESTORABLE",
                message="Selected configuration entry does not contain a full restorable playbook snapshot.",
                status_code=400,
            )
        next_version = self.repo.get_max_version(pb_name) + 1
        restored = Playbook(
            name=pb_name,
            description=str(prev.get("description", latest.description)),
            version=next_version,
            enabled=bool(prev.get("enabled", True)),
            configuration=prev["configuration"],
        )
        self.repo.create(restored)
        self.configs.record_history(
            changed_by_id=actor.id,
            setting_name=f"playbook:{pb_name}",
            previous_value={"version": latest.version, "configuration": latest.configuration},
            new_value={"version": restored.version, "configuration": restored.configuration, "restored_from": history_id},
        )
        self.audit.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="PLAYBOOK_CONFIG_ROLLED_BACK",
            resource_type="playbook",
            resource_id=restored.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"name": pb_name, "new_version": restored.version, "history_id": history_id},
        )
        self.db.commit()
        self.db.refresh(restored)
        return restored

    def execute_for_case(self, playbook_id: str, case_id: str, actor: User):
        pb = self.repo.get_by_id(playbook_id)
        if pb is None:
            raise NotFoundError(code="PLAYBOOK_NOT_FOUND", message="Playbook not found.")
        case = self.cases.get_by_id(case_id)
        if case is None:
            raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")
        return PlaybookExecutor(self.db).start_execution(playbook=pb, case=case, actor=actor)
