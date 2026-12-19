"""Attaquant scripte : cinq etapes, graine fixe, cibles en liste blanche.

Securite : l'attaquant n'agit QUE sur les objets du monde simule passes en
argument. Il n'ouvre aucune connexion reseau, n'ecrit aucun fichier hors du
repertoire de donnees, et ne connaît aucun composant de Sentinelle.

Chaque etape modifie REELLEMENT l'etat (groupes, sessions, soldes, lignes).
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from .world.bankapp import BankApp
from .world.clock import SimClock
from .world.directory import Directory
from .world.workstation import Workstation

# Liste blanche stricte : l'attaquant ne peut toucher que ces cibles-la.
ALLOWED_TARGETS = {"workstation", "ad", "app_primary"}


@dataclass
class AttackStepResult:
    step: int
    name: str
    ts: float
    detail: str
    events: list[dict[str, Any]] = field(default_factory=list)


class ScriptedAttacker:
    """Les 5 etapes du cas principal.

    Le decalage temporel est fixe : c'est ce qui rend deux executions
    comparables et le rejeu credible.
    """

    STEPS = [
        ("compromise_endpoint", "Compromission du poste"),
        ("enumerate_directory", "Reconnaissance de l'annuaire"),
        ("escalate_privileges", "Escalade de privileges"),
        ("lateral_to_app", "Mouvement lateral vers l'application"),
        ("destroy_app", "Destruction de l'application"),
    ]

    def __init__(self, seed: int = 20261218):
        self.seed = seed
        self.rng = random.Random(seed)
        self.victim = "jdupont"
        self.hostname = "PC-JDUPONT"
        self.target_group = "Domain Admins"
        self.destroy_ratio = 0.08
        self.blocked_at: int | None = None

    def reset(self, seed: int | None = None) -> None:
        self.seed = seed if seed is not None else self.seed
        self.rng = random.Random(self.seed)
        self.blocked_at = None

    def target(self, username: str, hostname: str) -> None:
        """Change la cible de l'attaque. Permet un second incident sur un autre
        poste et un autre compte : le premier incident ne bloque pas le second."""
        self.victim = username
        self.hostname = hostname

    def _guard(self, target: str) -> None:
        if target not in ALLOWED_TARGETS:
            raise PermissionError(f"cible hors liste blanche : {target}")

    # -- etapes ------------------------------------------------------------

    def compromise_endpoint(
        self, clock: SimClock, ws, emit
    ) -> AttackStepResult:
        self._guard("workstation")
        ts = clock.now()
        target_ws = None
        if hasattr(ws, "workstations"):
            target_ws = ws.get(self.hostname)
        elif getattr(ws, "hostname", None) == self.hostname:
            target_ws = ws
        if target_ws is not None:
            target_ws.start_process(ts, "update_helper.exe", "update_helper.exe --silent --persist")
        emit(ts, "process_started", "workstation", self.victim, {
            "process": "update_helper.exe",
            "cmdline": "update_helper.exe --silent --persist",
            "known": False,
            "host": self.hostname,
        })
        return AttackStepResult(1, "Compromission du poste", ts, "processus inconnu lance")

    def enumerate_directory(
        self, clock: SimClock, ws, directory: Directory, emit
    ) -> AttackStepResult:
        self._guard("ad")
        ts = clock.now()
        groups = directory.groups_of(self.victim)
        target_ws = None
        if hasattr(ws, "workstations"):
            target_ws = ws.get(self.hostname)
        if target_ws is not None:
            target_ws.contact("AD-01")
        emit(ts, "directory_queries", "ad", self.victim, {
            "queries": 47,
            "baseline": 3,
            "groups_listed": groups,
        })
        return AttackStepResult(
            2, "Reconnaissance de l'annuaire", ts, "47 requetes annuaire (base : 3)"
        )

    def escalate_privileges(
        self, clock: SimClock, directory: Directory, emit, ticket: str | None = None
    ) -> AttackStepResult:
        self._guard("ad")
        ts = clock.now()
        before = directory.groups_of(self.victim)
        directory.add_to_group(self.victim, self.target_group, ts, ticket)
        emit(ts, "group_changed", "ad", self.victim, {
            "user": self.victim,
            "group": self.target_group,
            "before": before,
            "after": directory.groups_of(self.victim),
            "ticket": ticket,
        })
        return AttackStepResult(
            3, "Escalade de privileges", ts, f"{self.victim} -> {self.target_group}"
        )

    def lateral_to_app(
        self, clock: SimClock, ws, directory: Directory, emit
    ) -> AttackStepResult:
        """Mouvement lateral. `ws` peut etre un poste ou la flotte entiere.

        Le monde resiste : un poste isole ne peut pas ouvrir de session, et un
        compte desactive ne peut pas s'authentifier. C'est ce qui rend le
        durcissement efficace.
        """
        self._guard("app_primary")
        ts = clock.now()

        # Resout le poste concerne par CETTE attaque.
        target_ws = None
        if hasattr(ws, "workstations"):          # WorkstationFleet
            target_ws = ws.get(self.hostname)
        elif getattr(ws, "hostname", None) == self.hostname:
            target_ws = ws
        if target_ws is None and hasattr(ws, "get"):
            target_ws = ws.get(self.hostname)

        if target_ws is not None and target_ws.network == "ISOLATED":
            emit(ts, "blocked_connection", "app_primary", self.victim, {
                "reason": "poste isole du reseau",
                "from_host": self.hostname,
            })
            return AttackStepResult(
                4, "Mouvement lateral", ts, "BLOQUE : poste isole, connexion impossible"
            )
        if directory.status(self.victim) != "ENABLED":
            emit(ts, "blocked_connection", "app_primary", self.victim, {
                "reason": "compte desactive",
                "user": self.victim,
            })
            return AttackStepResult(
                4, "Mouvement lateral", ts,
                "BLOQUE : compte desactive, authentification refusee"
            )

        if target_ws is not None:
            target_ws.contact("APP-01")
        session_id = f"sess-{self.rng.randrange(10**8):08d}"
        directory.open_session(session_id, self.victim, ts)
        emit(ts, "auth_to_app", "app_primary", self.victim, {
            "session": session_id,
            "privileged": directory.is_privileged(self.victim),
            "from_host": self.hostname,
        })
        return AttackStepResult(
            4, "Mouvement lateral", ts,
            f"connexion a l'application avec droits eleves ({session_id})"
        )

    def destroy_app(
        self, clock: SimClock, app: BankApp, emit, ratio: float | None = None,
        directory: Directory | None = None,
    ) -> AttackStepResult:
        """Detruit la base. Exige une session active : sans session, pas d'acces.

        C'est ce qui rend le durcissement efficace : en isolant le poste et en
        desactivant le compte AVANT le mouvement lateral, l'attaquant n'obtient
        jamais de session, donc jamais d'acces a la base.
        """
        self._guard("app_primary")
        ts = clock.now()

        if directory is not None and not directory.active_sessions(self.victim):
            emit(ts, "blocked_destruction", "app_primary", self.victim, {
                "reason": "aucune session active : pas d'acces a la base",
            })
            return AttackStepResult(
                5, "Destruction de l'application", ts,
                "BLOQUE : aucune session active, acces a la base refuse"
            )

        r = ratio if ratio is not None else self.destroy_ratio
        touched = app.destroy(r, self.rng)
        emit(ts, "mass_deletion", "app_primary", self.victim, {
            "ratio": r,
            "accounts_affected": touched,
            "remaining": app.account_count(),
            "total_balance": round(app.total_balance(), 2),
        })
        return AttackStepResult(
            5, "Destruction de l'application", ts, f"{touched} comptes detruits ou corrompus"
        )

    # -- journal -----------------------------------------------------------

    def plan(self) -> list[dict[str, Any]]:
        return [
            {"step": i + 1, "fn": fn, "label": label, "delay_s": delay}
            for i, ((fn, label), delay) in enumerate(zip(self.STEPS, STEP_DELAYS_S))
        ]


# Decalages temporels simules entre les etapes, alignes sur le cas documente :
# etape 4 a T+03:00 declenche le confinement ; etape 5 suit a T+03:05.
STEP_DELAYS_S = [0.0, 60.0, 60.0, 60.0, 5.0]
