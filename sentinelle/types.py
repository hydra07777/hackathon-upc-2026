"""Types partages par le monde simule, les agents et l'orchestrateur.

Regle de conception : tout ce qui traverse le graphe LangGraph ou le bus doit
etre serialisable en JSON. Les dataclasses de ce module ont donc toutes une
methode `to_dict()` / `from_dict()`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# --------------------------------------------------------------------------
# Enumerations
# --------------------------------------------------------------------------

class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionLevel(str, Enum):
    """Ce qu'une regle declenche quand elle est satisfaite.

    SURVEILLANCE : signal seulement, alimente le score de correlation.
    REVERSIBLE   : declenche immediatement les actions reversibles declarees
                   par la regle, sans attendre le score global. Reserve aux
                   detections a haute fidelite.
    IRREVERSIBLE : les actions declarees partent en file d'approbation humaine.
    """

    SURVEILLANCE = "surveillance"
    REVERSIBLE = "reversible"
    IRREVERSIBLE = "irreversible"


class Phase(str, Enum):
    """Phases du plan de reponse. L'ordre est impose par PHASE_ORDER."""

    CONTAIN = "CONTAIN"
    ROTATE = "ROTATE"
    RESTORE = "RESTORE"
    FAILOVER = "FAILOVER"
    CATCHUP = "CATCHUP"
    VERIFY = "VERIFY"
    HARDEN = "HARDEN"


PHASE_ORDER: list[Phase] = [
    Phase.CONTAIN,
    Phase.ROTATE,
    Phase.RESTORE,
    Phase.FAILOVER,
    Phase.CATCHUP,
    Phase.VERIFY,
    Phase.HARDEN,
]


class StepKind(str, Enum):
    """Nature d'une etape de la chaine de raisonnement."""

    PERCEIVE = "PERCEIVE"
    RULE_EVAL = "RULE_EVAL"
    INVESTIGATE = "INVESTIGATE"
    CONCLUDE = "CONCLUDE"
    CORRELATE = "CORRELATE"
    SCORE = "SCORE"
    DECIDE = "DECIDE"
    APPROVE = "APPROVE"
    ACT = "ACT"
    VERIFY = "VERIFY"
    ESCALATE = "ESCALATE"
    LLM = "LLM"
    HARDEN = "HARDEN"
    REPORT = "REPORT"


class ActionStatus(str, Enum):
    EXECUTED = "EXECUTED"
    ALREADY_SATISFIED = "ALREADY_SATISFIED"
    REJECTED_UNSIGNED = "REJECTED_UNSIGNED"
    REJECTED_NOT_WHITELISTED = "REJECTED_NOT_WHITELISTED"
    BLOCKED_PHASE_ORDER = "BLOCKED_PHASE_ORDER"
    BLOCKED_APPROVAL = "BLOCKED_APPROVAL"
    FAILED_POSTCONDITION = "FAILED_POSTCONDITION"


class Approval(str, Enum):
    AUTO = "auto"
    HUMAN_APPROVED = "human_approved"
    HUMAN_REJECTED = "human_rejected"
    NOT_REQUIRED = "not_required"


# --------------------------------------------------------------------------
# Signature HMAC
# --------------------------------------------------------------------------

def canonical(payload: dict[str, Any]) -> bytes:
    """Serialisation canonique d'un payload, pour une signature stable."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")


def sign(payload: dict[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()


def verify(payload: dict[str, Any], signature: str, key: bytes) -> bool:
    if not signature:
        return False
    return hmac.compare_digest(sign(payload, key), signature)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


# --------------------------------------------------------------------------
# Evenements du monde (capteurs bruts, non signes)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class WorldEvent:
    """Fait brut produit par le monde simule. Ce n'est pas encore une alerte.

    `source` distingue l'origine : l'attaquant simule, le monde lui-meme
    (trafic normal, snapshots) ou un agent (signal de vie).
    """

    ts: float
    kind: str
    asset: str
    actor: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    source: str = "world"
    id: str = field(default_factory=lambda: new_id("ev"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "kind": self.kind,
            "asset": self.asset,
            "actor": self.actor,
            "data": self.data,
            "source": self.source,
        }


# --------------------------------------------------------------------------
# Signaux des sous-agents (signes)
# --------------------------------------------------------------------------

@dataclass
class Signal:
    """Alerte produite par un sous-agent apres evaluation d'une regle."""

    ts: float
    agent: str
    rule: str
    asset: str
    severity: str
    action_level: str
    summary: str
    evidence: list[str] = field(default_factory=list)
    actor: str | None = None
    event_id: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    sig: str = ""
    id: str = field(default_factory=lambda: new_id("sg"))

    def payload(self) -> dict[str, Any]:
        """Payload signe : tout sauf l'identifiant et la signature elle-meme."""
        return {
            "ts": self.ts,
            "agent": self.agent,
            "rule": self.rule,
            "asset": self.asset,
            "severity": self.severity,
            "action_level": self.action_level,
            "summary": self.summary,
            "evidence": self.evidence,
            "actor": self.actor,
            "event_id": self.event_id,
            "data": self.data,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.payload()
        d["id"] = self.id
        d["sig"] = self.sig
        return d

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Signal":
        return Signal(
            ts=d["ts"],
            agent=d["agent"],
            rule=d["rule"],
            asset=d["asset"],
            severity=d["severity"],
            action_level=d["action_level"],
            summary=d["summary"],
            evidence=list(d.get("evidence", [])),
            actor=d.get("actor"),
            event_id=d.get("event_id"),
            data=dict(d.get("data", {})),
            sig=d.get("sig", ""),
            id=d.get("id", new_id("sg")),
        )


# --------------------------------------------------------------------------
# Demandes d'action (signees) et journal d'execution
# --------------------------------------------------------------------------

@dataclass
class ActionRequest:
    """Demande d'action emise par un agent. Elle n'execute rien par elle-meme."""

    ts: float
    agent: str
    action: str
    phase: str
    reason: str
    params: dict[str, Any] = field(default_factory=dict)
    origin: str = "rule"          # rule | plan | human
    sig: str = ""
    id: str = field(default_factory=lambda: new_id("ar"))

    def payload(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "agent": self.agent,
            "action": self.action,
            "phase": self.phase,
            "reason": self.reason,
            "params": self.params,
            "origin": self.origin,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.payload()
        d["id"] = self.id
        d["sig"] = self.sig
        return d


@dataclass
class ActionRecord:
    """Trace d'execution : la preuve qu'une action a reellement change le monde."""

    ts: float
    agent: str
    action: str
    phase: str
    status: str
    approval: str
    reason: str
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)
    postcondition: str = ""
    postcondition_ok: bool = False
    detail: str = ""
    request_id: str = ""
    id: str = field(default_factory=lambda: new_id("ax"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "agent": self.agent,
            "action": self.action,
            "phase": self.phase,
            "status": self.status,
            "approval": self.approval,
            "reason": self.reason,
            "before": self.before,
            "after": self.after,
            "postcondition": self.postcondition,
            "postcondition_ok": self.postcondition_ok,
            "detail": self.detail,
            "request_id": self.request_id,
        }


# --------------------------------------------------------------------------
# Chaine de raisonnement
# --------------------------------------------------------------------------

@dataclass
class ReasoningStep:
    """Une etape de la chaine de raisonnement, avec son parent causal."""

    ts: float
    kind: str
    agent: str
    title: str
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    parent_id: str | None = None
    id: str = field(default_factory=lambda: new_id("rs"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "kind": self.kind,
            "agent": self.agent,
            "title": self.title,
            "detail": self.detail,
            "data": self.data,
            "parent_id": self.parent_id,
        }


# --------------------------------------------------------------------------
# Appels LLM
# --------------------------------------------------------------------------

@dataclass
class LLMCall:
    """Trace d'un appel a un modele, y compris les replis."""

    ts: float
    task: str
    provider: str
    model: str
    latency_ms: int
    prompt: str
    output: str
    fallback_events: list[str] = field(default_factory=list)
    tokens: dict[str, Any] = field(default_factory=dict)
    injected_flag: bool = False
    id: str = field(default_factory=lambda: new_id("llm"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "task": self.task,
            "provider": self.provider,
            "model": self.model,
            "latency_ms": self.latency_ms,
            "prompt": self.prompt,
            "output": self.output,
            "fallback_events": self.fallback_events,
            "tokens": self.tokens,
            "injected_flag": self.injected_flag,
        }
