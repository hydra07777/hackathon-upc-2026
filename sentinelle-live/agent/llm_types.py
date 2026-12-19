"""Types de l'agent live.

Version autonome : le projet principal a `sentinelle/types.py` comme module de
package, donc son import est relatif (`from .types import ...`). Ici l'agent
est un repertoire de scripts executes directement, pas un package : l'import
doit etre absolu.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any


def new_id(prefix: str) -> str:
    """Identifiant court et unique, prefixed pour qu'on sache de quoi il s'agit."""
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


@dataclass
class LLMCall:
    """Trace d'un appel a un modele, y compris les replis.

    `fallback_events` liste ce qui a echoue avant que cet appel reussisse :
    c'est ce qui permet a l'operateur de savoir que le modele a repondu ou
    que c'est le rendu deterministe qui a pris le relais.
    """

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
            "output": self.output,
            "fallback_events": list(self.fallback_events),
            "tokens": dict(self.tokens),
            "injected_flag": self.injected_flag,
        }
