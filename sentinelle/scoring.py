"""Correlation et score de gravite.

Formule du cas documente :

    score = w_corr * correlation
          + w_crit * criticite
          + w_sens * sensibilite

- `correlation` : nombre d'agents distincts qui alertent sur le meme acteur,
  normalise par le nombre d'agents actifs.
- `criticite` / `sensibilite` : valeurs de l'actif le plus expose touche.

Les poids et les seuils viennent de la configuration : le durcissement peut
les changer sans modifier ce fichier.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .types import Signal

# Acteur fictif pour les signaux qui ne se rattachent a aucun compte.
SYSTEM_ACTOR = "__systeme__"


def correlate(signals: list[Signal], window_s: float, now: float) -> dict[str, list[Signal]]:
    """Regroupe les signaux par acteur sur une fenetre glissante.

    Les signaux sans acteur (ex. ecart de soldes) sont regroupes sous
    `SYSTEM_ACTOR` : ils ne peuvent pas etre rattaches a un compte, mais ils
    doivent quand meme compter.
    """
    groups: dict[str, list[Signal]] = defaultdict(list)
    for s in signals:
        if now - s.ts > window_s:
            continue
        groups[s.actor or SYSTEM_ACTOR].append(s)
    return dict(groups)


def score(
    signals: list[Signal],
    config,
    now: float,
) -> dict[str, Any]:
    """Calcule le score de gravite et son detail justificatif.

    Le detail est destine a l'affichage : un score sans justification n'est
    pas presentable devant un jury.
    """
    window = config.correlation_window_s
    groups = correlate(signals, window, now)

    if not groups:
        return {
            "score": 0.0,
            "actor": None,
            "agents": [],
            "rules": [],
            "asset": None,
            "correlation": 0.0,
            "criticite": 0.0,
            "sensibilite": 0.0,
            "detail": "aucun signal dans la fenetre",
        }

    # Le groupe le plus alarmant porte le score : c'est l'acteur qu'on traite.
    # On compare le nombre d'AGENTS distincts, pas le nombre de signaux : un
    # agent qui emet trois signaux n'est pas plus alarmant qu'un agent qui en
    # emet un. C'est la correlation inter-agents qui fait monter le score.
    def group_rank(kv) -> tuple[int, int]:
        sigs = kv[1]
        return (len({s.agent for s in sigs}), len(sigs))

    actor, actor_signals = max(groups.items(), key=group_rank)
    agents = sorted({s.agent for s in actor_signals})
    rules = sorted({s.rule for s in actor_signals})

    # Le groupe `__systeme__` (signaux sans acteur : ecart de soldes, etc.) ne
    # designe aucun compte. Si c'est lui qui porte le score, on retient quand
    # meme l'acteur identifie le plus alarmant : sans cela, l'orchestrateur
    # essaierait d'agir sur un compte qui n'existe pas.
    if actor == SYSTEM_ACTOR:
        named = {a: s for a, s in groups.items() if a != SYSTEM_ACTOR}
        if named:
            actor, actor_signals = max(named.items(), key=group_rank)
            agents = sorted({s.agent for s in actor_signals})
            rules = sorted({s.rule for s in actor_signals})

    # Actif le plus expose parmi les signaux du groupe.
    assets = [s.asset for s in actor_signals if s.asset in config.assets]
    asset = max(assets, key=lambda a: config.assets[a]["criticite"]) if assets else None

    corr = min(1.0, len(agents) / max(1, config.correlation_norm))
    crit = (config.assets[asset]["criticite"] / 100.0) if asset else 0.0
    sens = (config.assets[asset]["sensibilite"] / 100.0) if asset else 0.0

    w = config.weights
    total = (
        w["correlation"] * corr + w["criticite"] * crit + w["sensibilite"] * sens
    ) * 100.0

    return {
        "score": round(total, 1),
        "actor": actor,
        "agents": agents,
        "rules": rules,
        "asset": asset,
        "correlation": round(corr, 3),
        "criticite": round(crit, 3),
        "sensibilite": round(sens, 3),
        "detail": (
            f"{len(agents)} agent(s) sur {actor} en {window:.0f}s "
            f"({', '.join(agents)}) ; actif le plus expose : {asset}"
        ),
    }


def decision(score_value: float, config) -> str:
    """Palier de decision selon les seuils de la configuration."""
    th = config.thresholds
    if score_value < th["reversible"]:
        return "surveillance"
    if score_value <= th["irreversible"]:
        return "reversible"
    return "irreversible"
