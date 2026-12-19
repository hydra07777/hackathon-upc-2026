"""Alertes : transformer un signal technique en message comprehensible.

PROBLEME. Un `Signal` porte `actor`, `asset`, `severity`, mais rien ne les
met en forme. L'interface affiche des vignettes de journal, pas une alerte.
Un operateur doit pouvoir repondre en une seconde a : QUI, QUOI, OU, DEPUIS
QUAND, ET QUE FAIT-ON.

Ce module fait cette transformation, et rien d'autre. Il ne decide de rien :
il ne fait que nommer ce que les agents ont deja determine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Ou se trouve chaque actif, en clair. C'est ce que l'operateur veut savoir.
ASSET_LOCATION = {
    "workstation": "Poste utilisateur",
    "ad": "Annuaire Active Directory",
    "app_primary": "Application bancaire (zone interne)",
    "app_replica": "Application bancaire (replique externe)",
    "agent": "Couche d'agents",
}

# Qui est vise, en clair.
ACTOR_ROLE = {
    "jdupont": "employe, compte standard",
    "mbernard": "employe, compte standard",
    "alabo": "employe, compte standard",
    "admin_ad": "administrateur AD",
    "svc_monitoring": "compte de service monitoring",
    "admin_backup": "compte appat (jamais utilise legitimement)",
}

SEVERITY_LABEL = {
    "low": "Faible",
    "medium": "Moyenne",
    "high": "Elevee",
    "critical": "Critique",
    "info": "Information",
}

ACTION_LABEL = {
    "surveillance": "Surveillance renforcee",
    "reversible": "Mesures reversibles automatiques",
    "irreversible": "Validation humaine requise",
}

# Ce que l'agent a fait, ou va faire, en une phrase.
ACTION_VERB = {
    "isolate_endpoint": "a isole le poste du reseau",
    "disable_account": "a desactive le compte",
    "revoke_sessions": "a revoque les sessions",
    "set_readonly": "a passe l'application en lecture seule",
    "rotate_secrets_compromised": "a tourne le secret du compte",
    "rotate_secrets_global": "a tourne tous les secrets",
    "choose_clean_snapshot": "a choisi le dernier snapshot sain",
    "restore_snapshot": "a restaure le snapshot sur la replique",
    "failover_to_replica": "a bascule le trafic vers la replique",
    "replay_transactions": "a rejoue les transactions en attente",
    "freeze_sensitive_transactions": "a gele les transactions sensibles",
    "quarantine_permanente": "a mis le poste en quarantaine durable",
    "release_endpoint": "a rebranche le poste",
}


@dataclass
class Alert:
    """Une alerte lisible par un humain, avec sa localisation."""

    id: str
    ts: float
    time_label: str
    agent: str
    rule: str

    # -- le QUOI --
    title: str
    detail: str
    severity: str
    severity_label: str

    # -- le OU : c'est ce qui manquait --
    asset: str
    asset_label: str
    host: str | None
    where: str

    # -- le QUI --
    actor: str | None
    actor_label: str

    # -- le ET ALORS --
    action_level: str
    action_label: str
    evidence: list[str] = field(default_factory=list)
    incident: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "time_label": self.time_label,
            "agent": self.agent,
            "rule": self.rule,
            "title": self.title,
            "detail": self.detail,
            "severity": self.severity,
            "severity_label": self.severity_label,
            "asset": self.asset,
            "asset_label": self.asset_label,
            "host": self.host,
            "where": self.where,
            "actor": self.actor,
            "actor_label": self.actor_label,
            "action_level": self.action_level,
            "action_label": self.action_label,
            "evidence": self.evidence,
            "incident": self.incident,
        }


def _where(asset: str, host: str | None) -> str:
    """Construit la localisation en une phrase."""
    base = ASSET_LOCATION.get(asset, asset)
    if host:
        return f"{base} — poste {host}"
    return base


def _actor_label(actor: str | None) -> str:
    if not actor:
        return "non identifie"
    role = ACTOR_ROLE.get(actor)
    return f"{actor} ({role})" if role else actor


def alert_from_signal(signal: dict[str, Any], time_label: str,
                      incident: str | None = None) -> Alert:
    """Transforme un signal signe en alerte lisible."""
    data = signal.get("data") or {}
    host = data.get("host")
    asset = signal.get("asset", "?")
    actor = signal.get("actor")

    return Alert(
        id=signal.get("id", ""),
        ts=signal.get("ts", 0.0),
        time_label=time_label,
        agent=signal.get("agent", "?"),
        rule=signal.get("rule", "?"),
        title=signal.get("summary", "Signal sans description"),
        detail=signal.get("rule", ""),
        severity=signal.get("severity", "info"),
        severity_label=SEVERITY_LABEL.get(signal.get("severity", "info"), "?"),
        asset=asset,
        asset_label=ASSET_LOCATION.get(asset, asset),
        host=host,
        where=_where(asset, host),
        actor=actor,
        actor_label=_actor_label(actor),
        action_level=signal.get("action_level", "surveillance"),
        action_label=ACTION_LABEL.get(signal.get("action_level", ""), "?"),
        evidence=list(signal.get("evidence", [])),
        incident=incident,
    )


def alert_from_action(record: dict[str, Any], time_label: str,
                      incident: str | None = None) -> Alert:
    """Transforme une action executee en alerte : ce qui a reellement change."""
    action = record.get("action", "?")
    agent = record.get("agent", "?")
    status = record.get("status", "?")
    verb = ACTION_VERB.get(action, f"a execute {action}")

    params_after = record.get("after") or {}
    before = record.get("before") or {}
    host = params_after.get("poste") or before.get("poste")
    actor = params_after.get("account") or before.get("account")

    if status == "ALREADY_SATISFIED":
        title = f"{agent} n'a rien change : {action} deja satisfaite"
        severity = "info"
    elif status == "EXECUTED":
        title = f"{agent} {verb}"
        severity = "high"
    else:
        title = f"{agent} n'a pas pu executer {action}"
        severity = "medium"

    return Alert(
        id=record.get("id", ""),
        ts=record.get("ts", 0.0),
        time_label=time_label,
        agent=agent,
        rule=action,
        title=title,
        detail=record.get("reason", ""),
        severity=severity,
        severity_label=SEVERITY_LABEL.get(severity, "?"),
        asset="app_primary" if "replica" in action or "restore" in action else "workstation",
        asset_label=ASSET_LOCATION.get(
            "app_primary" if "replica" in action or "restore" in action else "workstation", ""
        ),
        host=host,
        where=_where("workstation", host) if host else "plusieurs actifs",
        actor=actor,
        actor_label=_actor_label(actor),
        action_level="reversible" if record.get("approval") == "auto" else "irreversible",
        action_label=ACTION_LABEL.get(
            "reversible" if record.get("approval") == "auto" else "irreversible", ""
        ),
        evidence=[record.get("detail", "")] if record.get("detail") else [],
        incident=incident,
    )


def build_alerts(signals: list[dict], records: list[dict],
                 clock, incident: str | None = None) -> list[Alert]:
    """Construit la liste des alertes, triee par ordre chronologique."""
    alerts: list[Alert] = []
    for s in signals:
        alerts.append(alert_from_signal(s, clock.fmt(s.get("ts", 0)), incident))
    for r in records:
        alerts.append(alert_from_action(r, clock.fmt(r.get("ts", 0)), incident))
    alerts.sort(key=lambda a: a.ts)
    return alerts


def banner(alert: Alert) -> str:
    """Bandeau d'alerte HTML : QUI, QUOI, OU, ET ALORS."""
    from ui.components import COLORS, CSS, e

    color = {
        "critical": COLORS["bad"], "high": COLORS["bad"],
        "medium": COLORS["warn"], "low": COLORS["info"],
        "info": COLORS["neutral"],
    }.get(alert.severity, COLORS["neutral"])

    evidence = "".join(f"<li>{e(x)}</li>" for x in alert.evidence[:4])
    evidence_block = f'<ul style="margin:6px 0 0 18px;font-size:12px">{evidence}</ul>' if evidence else ""

    return (
        f'{CSS}<div style="border-left:5px solid {color};border-radius:0 10px 10px 0;'
        f'padding:12px 14px;margin:8px 0;background:#fff;'
        f'box-shadow:0 1px 3px rgba(0,0,0,.08)">'
        f'<div style="display:flex;justify-content:space-between;align-items:baseline">'
        f'<span style="font-weight:700;font-size:14px;color:#111827">{e(alert.title)}</span>'
        f'<span style="font-size:11px;color:#6B7280">{e(alert.time_label)}</span></div>'
        f'<div style="margin-top:6px;font-size:12px;color:#374151">'
        f'<b>Ou</b> : {e(alert.where)}<br>'
        f'<b>Qui</b> : {e(alert.actor_label)}<br>'
        f'<b>Detecte par</b> : <code>{e(alert.agent)}</code> · '
        f'regle <code>{e(alert.rule)}</code> · gravite {e(alert.severity_label)}<br>'
        f'<b>Suite</b> : {e(alert.action_label)}</div>'
        f"{evidence_block}</div>"
    )
