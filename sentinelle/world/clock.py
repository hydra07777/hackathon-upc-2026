"""Horloge simulee.

Tout le raisonnement de Sentinelle utilise le temps SIMULE, jamais l'horloge
murale. Deux executions avec la meme graine produisent donc exactement la meme
chronologie, ce qui rend le rejeu et le comparatif A/B credibles.

Pendant une approbation humaine, le monde est fige (choix de conception) : le
temps d'attente est comptabilise separement et alimente le calcul du RTO.
"""

from __future__ import annotations

import time


class SimClock:
    def __init__(self, start: float = 0.0):
        self.t = float(start)
        self.human_wait_s = 0.0          # temps simule passe en attente d'un humain
        self._wait_started_at: float | None = None

    def now(self) -> float:
        return self.t

    def advance(self, dt: float) -> float:
        self.t += float(dt)
        return self.t

    # -- attente humaine ----------------------------------------------------

    def begin_human_wait(self) -> None:
        if self._wait_started_at is None:
            self._wait_started_at = time.monotonic()

    def end_human_wait(self) -> float:
        """Cloture l'attente et convertit le temps reel en secondes simulees.

        Le facteur `HUMAN_TIME_FACTOR` est une hypothese de demo : une seconde
        reelle d'attente vaut N secondes simulees. C'est explicite et assumé,
        pas une mesure.
        """
        if self._wait_started_at is None:
            return 0.0
        elapsed_real = time.monotonic() - self._wait_started_at
        simulated = elapsed_real * HUMAN_TIME_FACTOR
        self.human_wait_s += simulated
        self.t += simulated
        self._wait_started_at = None
        return simulated

    def fmt(self, t: float | None = None) -> str:
        """Formate un instant simule en T+MM:SS."""
        v = self.t if t is None else t
        m, s = divmod(int(v), 60)
        return f"T+{m:02d}:{s:02d}"


# Hypothese de demo : 1 seconde reelle d'attente humaine = 60 secondes simulees.
HUMAN_TIME_FACTOR = 60.0
