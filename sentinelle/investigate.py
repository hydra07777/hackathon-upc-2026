"""Enquete : un agent cherche avant de conclure.

C'est ce qui distingue un agent d'un script. Un script dit `si X alors Y`.
Un agent dit `j'ai observe X, j'ai verifie A, B et C, et voici mon verdict`.

Le mecanisme est volontairement simple et 100 % deterministe : une enquete est
une suite d'etapes, chacune etant une QUESTION posee au monde et une REPONSE
lue. L'agent ne decide qu'apres. Aucun LLM, aucune latence, aucune surface
d'attaque nouvelle.

Chaque etape produit une trace typée `INVESTIGATE`, ce qui rend la chaine de
raisonnement visible : on voit l'agent chercher, pas seulement reagir.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .types import ReasoningStep, new_id


@dataclass
class Question:
    """Une question posee au monde par l'agent."""

    key: str                        # identifiant court, ex. "ticket"
    label: str                      # ce que l'agent cherche, en clair
    asked: Callable[[], Any]        # la requete elle-meme, en lecture seule
    expected_suspicious: Any = None  # valeur qui ferait pencher vers l'alerte
    verdict_suspicious: str = ""     # phrase si la reponse est suspecte
    verdict_clean: str = ""          # phrase si la reponse est rassurante


@dataclass
class Answer:
    """La reponse obtenue, et ce que l'agent en conclut."""

    key: str
    label: str
    value: Any
    suspicious: bool
    verdict: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "value": self.value,
            "suspicious": self.suspicious,
            "verdict": self.verdict,
        }


@dataclass
class Investigation:
    """Une enquete complete : des questions, des reponses, un verdict."""

    id: str
    agent: str
    subject: str                    # ce qu'on enquête, ex. "jdupont -> Domain Admins"
    ts: float
    questions: list[Question] = field(default_factory=list)
    answers: list[Answer] = field(default_factory=list)
    steps: list[ReasoningStep] = field(default_factory=list)
    concluded: bool = False
    verdict: str = ""
    suspicious: bool = False

    @property
    def suspicion_ratio(self) -> float:
        if not self.answers:
            return 0.0
        return sum(1 for a in self.answers if a.suspicious) / len(self.answers)


class Investigator:
    """Conduit les enquetes d'un agent et produit la trace associee."""

    def __init__(self, agent_id: str, trace_fn: Callable[..., ReasoningStep]):
        self.agent_id = agent_id
        self._trace = trace_fn
        self.investigations: list[Investigation] = []

    def open(self, ts: float, subject: str, parent_id: str | None = None) -> Investigation:
        """Ouvre une enquete. La trace montre que l'agent suspend son jugement."""
        inv = Investigation(id=new_id("inv"), agent=self.agent_id, subject=subject, ts=ts)
        step = self._trace(
            ts, "INVESTIGATE", f"Enquete ouverte : {subject}",
            detail="l'agent suspend son jugement et va verifier avant de conclure",
            data={"investigation": inv.id}, parent_id=parent_id,
        )
        inv.steps.append(step)
        self.investigations.append(inv)
        return inv

    def ask(self, inv: Investigation, question: Question, ts: float) -> Answer:
        """Pose une question au monde et lit la reponse."""
        try:
            value = question.asked()
        except Exception as exc:  # pragma: no cover - une sonde qui echoue
            value = f"erreur: {type(exc).__name__}"

        suspicious = (
            question.expected_suspicious is not None
            and value == question.expected_suspicious
        )
        # Une reponse "vraie" est suspecte quand la question est formulee ainsi.
        if question.expected_suspicious is True:
            suspicious = bool(value)

        verdict = question.verdict_suspicious if suspicious else question.verdict_clean
        answer = Answer(
            key=question.key, label=question.label, value=value,
            suspicious=suspicious, verdict=verdict,
        )
        inv.answers.append(answer)

        step = self._trace(
            ts, "INVESTIGATE",
            f"{'Suspect' if suspicious else 'Rassurant'} — {question.label}",
            detail=f"reponse : {value} → {verdict}",
            data={**answer.to_dict(), "investigation": inv.id},
            parent_id=inv.steps[0].id if inv.steps else None,
        )
        inv.steps.append(step)
        return answer

    def conclude(self, inv: Investigation, ts: float, threshold: float = 0.5,
                 parent_id: str | None = None,
                 veto_keys: tuple[str, ...] = ()) -> Investigation:
        """Conclut l'enquete.

        Deux mecanismes :

        - **Majorite** : il faut au moins `threshold` de reponses suspectes.
          Une seule reponse suspecte ne suffit pas, c'est la convergence qui
          declenche.

        - **Veto** : certaines reponses sont decisives a elles seules. Un
          ticket de changement valide innocente l'operation, meme si tout le
          reste est suspect. C'est volontaire : sans ce veto, une operation
          legitime declaree declencherait une alerte, et l'agent serait
          inutilisable en production.
        """
        vetoed = [a for a in inv.answers if a.key in veto_keys and not a.suspicious]
        ratio = inv.suspicion_ratio
        inv.suspicious = (ratio >= threshold) and not vetoed
        inv.concluded = True

        n_sus = sum(1 for a in inv.answers if a.suspicious)
        if vetoed:
            inv.verdict = (
                f"veto de {', '.join(a.key for a in vetoed)} : operation legitime "
                f"malgre {n_sus} reponse(s) suspecte(s) sur {len(inv.answers)}"
            )
        else:
            inv.verdict = (
                f"{n_sus} reponse(s) suspecte(s) sur {len(inv.answers)} : "
                + ("alerte confirmee" if inv.suspicious else "rien d'anormal, pas d'alerte")
            )

        step = self._trace(
            ts, "CONCLUDE",
            f"Verdict de l'enquete : {'ALERTE' if inv.suspicious else 'RAS'}",
            detail=inv.verdict,
            data={"ratio": round(ratio, 2), "threshold": threshold,
                  "veto": [a.key for a in vetoed],
                  "answers": [a.to_dict() for a in inv.answers],
                  "investigation": inv.id},
            parent_id=inv.steps[0].id if inv.steps else parent_id,
        )
        inv.steps.append(step)
        return inv

    def last(self) -> Investigation | None:
        return self.investigations[-1] if self.investigations else None

    def summary(self) -> list[dict[str, Any]]:
        return [
            {
                "id": inv.id,
                "agent": inv.agent,
                "subject": inv.subject,
                "ts": inv.ts,
                "questions": len(inv.answers),
                "suspicious": inv.suspicious,
                "verdict": inv.verdict,
                "answers": [a.to_dict() for a in inv.answers],
            }
            for inv in self.investigations
        ]
