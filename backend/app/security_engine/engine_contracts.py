"""
Foundational Security Engine contracts for IncidentFlow.
Part 1 establishes clean domain interfaces; full automated rule evaluation,
playbook execution, mock enrichment, containment simulation, rollback, and
metrics calculations are implemented in Part 2.
"""

from typing import Any, Protocol

from app.schemas.alert import NormalizedAlert, SecurityDecision


class RuleEvaluator(Protocol):
    def evaluate(self, alert: NormalizedAlert) -> SecurityDecision: ...


class PlaybookRunner(Protocol):
    def execute_step(self, step_type: str, parameters: dict[str, Any]) -> dict[str, Any]: ...


class ApprovalPolicy(Protocol):
    def can_decide(self, requested_by_id: str, decided_by_id: str, actor_role: str) -> bool: ...


class MockEnrichmentProvider(Protocol):
    def enrich(self, indicator_type: str, indicator_value: str) -> dict[str, Any]: ...


class ContainmentSimulator(Protocol):
    def simulate(self, action: str, target: str) -> dict[str, Any]: ...


class RollbackManager(Protocol):
    def rollback(self, execution_id: str) -> dict[str, Any]: ...


class MetricsCalculator(Protocol):
    def compute(self) -> dict[str, Any]: ...
