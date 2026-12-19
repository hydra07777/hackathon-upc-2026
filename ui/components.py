"""Composants visuels reutilisables de l'interface.

Pas de dependance a un binaire externe : la topologie est dessinee en HTML/CSS,
ce qui evite d'avoir a installer Graphviz sur la machine de demonstration.
"""

from __future__ import annotations

import html
from typing import Any

# Palette : etats du monde. Vert = sain, rouge = compromis, orange = alerte,
# gris = isole / hors service.
COLORS = {
    "ok": "#1B8A5A",
    "warn": "#C77D0A",
    "bad": "#C0392B",
    "off": "#6B7280",
    "info": "#2C5F9E",
    "agent": "#4A4A8A",
    "neutral": "#9CA3AF",
}

CSS = """
<style>
.sent-card {
    border: 1px solid #E5E7EB; border-radius: 10px; padding: 12px 14px;
    background: #FFFFFF; margin-bottom: 8px; color: #111827;
}
.sent-card h4 { margin: 0 0 6px 0; font-size: 14px; color: #111827; }
/* Le theme Streamlit est sombre : tout texte pose sur un fond clair doit
   recevoir une couleur explicite, sinon il herite d'un gris pale illisible. */
.sent-step, .sent-approve, .sent-banner { color: #111827; }
.sent-step .t { color: #111827; }
.sent-step .dt { color: #4B5563; }
.sent-step .a { color: #6B7280; }
.sent-muted { color: #6B7280; font-size: 12px; }
.sent-zone {
    border: 2px dashed #CBD5E1; border-radius: 14px; padding: 16px;
    background: #F8FAFC; margin-bottom: 12px;
}
.sent-zone-title {
    font-size: 12px; font-weight: 700; letter-spacing: .08em;
    text-transform: uppercase; color: #64748B; margin-bottom: 10px;
}
.sent-zone.ext { border-color: #A5B4FC; background: #F5F7FF; }
.sent-zone.int { border-color: #FCA5A5; background: #FFF7F7; }
.sent-node {
    display: inline-block; min-width: 150px; padding: 10px 12px;
    border-radius: 10px; border: 2px solid; margin: 4px;
    text-align: center; vertical-align: top; background: #fff;
}
.sent-node .n { font-weight: 600; font-size: 13px; color: #111827; }
.sent-node .s { font-size: 11px; margin-top: 3px; font-weight: 600; }
.sent-node .d { font-size: 11px; color: #6B7280; margin-top: 2px; }
.sent-agent {
    display: inline-block; padding: 8px 12px; margin: 4px;
    border-radius: 999px; border: 2px solid #4A4A8A; background: #F5F5FF;
    font-size: 12px; color: #3730A3;
}
.sent-agent .d { display: block; font-size: 10px; color: #6B7280; }
.sent-agent.silent { border-color: #C0392B; background: #FDEDEC; color: #922B21; }
.sent-row { display: flex; flex-wrap: wrap; gap: 6px; align-items: stretch; }
.sent-arrow { text-align: center; color: #94A3B8; font-size: 18px; margin: 4px 0; }
.sent-step {
    border-left: 3px solid #E5E7EB; padding: 8px 12px; margin: 6px 0;
    background: #FFFFFF; border-radius: 0 8px 8px 0;
}
.sent-step.child { margin-left: 26px; border-left-style: dashed; }
.sent-step .k {
    display: inline-block; font-size: 10px; font-weight: 700; padding: 2px 7px;
    border-radius: 4px; color: #fff; margin-right: 6px; letter-spacing: .04em;
}
.sent-step .t { font-weight: 600; font-size: 13px; color: #111827; }
.sent-step .dt { font-size:12px; color:#4B5563; margin-top:3px; }
.sent-step .a { font-size:11px; color:#6B7280; }
/* Variante autonome : la carte d'approbation n'est pas dans une `.sent-step`.
   Sans cette regle, le texte herite de la couleur du theme (gris clair) sur
   un fond ambre clair, et devient illisible. */
.sent-approve .dt { font-size:12px; color:#374151; margin-top:5px; }
.sent-approve .dt b { color:#111827; }
.sent-approve .dt code { color:#92400E; background:#FEF3C7; padding:1px 4px;
                        border-radius:3px; font-size:11px; }
.sent-badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 600; color: #fff;
}
.sent-approve {
    border: 2px solid #F59E0B; border-radius: 12px; padding: 16px;
    background: #FFFBEB; margin: 10px 0;
}
</style>
"""

KIND_COLORS = {
    "PERCEIVE": COLORS["neutral"],
    "RULE_EVAL": COLORS["info"],
    "CORRELATE": "#7C3AED",
    "SCORE": COLORS["warn"],
    "DECIDE": COLORS["agent"],
    "APPROVE": "#F59E0B",
    "ACT": COLORS["ok"],
    "VERIFY": "#0E7490",
    "ESCALATE": COLORS["bad"],
    "LLM": "#9333EA",
    "HARDEN": "#047857",
    "REPORT": "#1F2937",
}

KIND_LABELS = {
    "PERCEIVE": "LIT",
    "RULE_EVAL": "RÈGLE",
    "CORRELATE": "CORRÈLE",
    "SCORE": "SCORE",
    "DECIDE": "DÉCIDE",
    "APPROVE": "APPROUVE",
    "ACT": "AGIT",
    "VERIFY": "VÉRIFIE",
    "ESCALATE": "ESCALADE",
    "LLM": "LLM",
    "HARDEN": "DURCIT",
    "REPORT": "RAPPORT",
}


def e(text: Any) -> str:
    """Echappe systematiquement : aucun contenu de log ne devient du HTML."""
    return html.escape(str(text), quote=True)


def node(name: str, status: str, detail: str = "", color: str = "ok") -> str:
    c = COLORS.get(color, COLORS["neutral"])
    d = f'<div class="d">{e(detail)}</div>' if detail else ""
    return (
        f'<div class="sent-node" style="border-color:{c}">'
        f'<div class="n">{e(name)}</div>'
        f'<div class="s" style="color:{c}">{e(status)}</div>{d}</div>'
    )


def agent_pill(agent_id: str, detail: str = "", silent: bool = False) -> str:
    cls = "sent-agent silent" if silent else "sent-agent"
    d = f'<span class="d">{e(detail)}</span>' if detail else ""
    return f'<div class="{cls}">{e(agent_id)}{d}</div>'


def topology(world_state: dict, agents: list[dict], attacker_step: int,
             agents_alive: dict[str, bool]) -> str:
    """Dessine les deux zones avec l'etat reel des actifs."""
    assets = world_state["assets"]

    ws_color = "bad" if attacker_step >= 1 else "ok"
    ws_status = "ISOLÉ" if assets["workstation"] == "ISOLATED" else "CONNECTÉ"
    if attacker_step >= 1 and assets["workstation"] != "ISOLATED":
        ws_status = "INFECTÉ"

    acct = assets["account_jdupont"]
    ad_color = "bad" if attacker_step >= 3 else "ok"
    ad_status = "COMPROMIS" if attacker_step >= 3 else "SAIN"
    if acct == "DISABLED":
        ad_color, ad_status = "off", "COMPTE DÉSACTIVÉ"

    svc = assets["app_primary"]
    app_color = {"RUNNING": "ok", "READONLY": "warn", "DOWN": "bad"}.get(svc, "neutral")
    if attacker_step >= 5 and svc == "RUNNING":
        app_color = "bad"

    rep = assets["app_replica"]
    rep_color = "ok" if rep == "ACTIVE" else "neutral"

    internal_agents = [a for a in agents if a["zone"] == "interne"]
    external_agents = [a for a in agents if a["zone"] == "externe"]

    def pills(items: list[dict]) -> str:
        out = []
        for a in items:
            silent = not agents_alive.get(a["agent"], True)
            detail = f"{a['signaux']} signal · {a['executees']} action"
            if silent:
                detail = "MUET — perte de visibilité"
            out.append(agent_pill(a["agent"], detail, silent))
        return "".join(out)

    attacker = ""
    if attacker_step > 0:
        labels = ["Compromission", "Reconnaissance", "Escalade AD",
                  "Mouvement latéral", "Destruction"]
        reached = labels[:attacker_step]
        attacker = (
            '<div class="sent-card" style="border-color:#C0392B;background:#FDEDEC">'
            '<h4 style="color:#922B21">Attaquant — progression</h4>'
            + " → ".join(f'<span class="sent-badge" style="background:{COLORS["bad"]}">'
                         f'{e(r)}</span>' for r in reached)
            + "</div>"
        )

    return f"""
{CSS}
{attacker}
<div class="sent-zone ext">
  <div class="sent-zone-title">Serveur externe — zone de confiance</div>
  <div class="sent-row">
    {node("Orchestrateur", "ACTIF", f"score {world_state['risk_score']}", "info")}
    {node("Application réplique", rep, f"{world_state['snapshots']} snapshots", rep_color)}
    {node("Registre snapshots", "AJOUT SEUL", "chaîne de hash", "info")}
  </div>
  <div class="sent-row" style="margin-top:8px">{pills(external_agents)}</div>
</div>

<div class="sent-arrow">▲ signaux signés HMAC &nbsp;·&nbsp; ▼ actions en liste blanche</div>

<div class="sent-zone int">
  <div class="sent-zone-title">Réseau interne de la banque — zone compromise</div>
  <div class="sent-row">
    {node("Poste utilisateur", ws_status, "pc-jdupont", ws_color)}
    {node("Annuaire (AD)", ad_status, f"jdupont : {acct}", ad_color)}
    {node("Application bancaire", svc, f"{world_state['accounts']} comptes", app_color)}
  </div>
  <div class="sent-row" style="margin-top:8px">{pills(internal_agents)}</div>
</div>
"""


def reasoning_tree(steps: list[dict], only_agent: str | None = None,
                   only_kinds: list[str] | None = None) -> str:
    """Arbre causal : chaque etape est indentee sous son parent."""
    if not steps:
        return '<div class="sent-muted">Aucune étape de raisonnement pour le moment.</div>'

    if only_agent:
        steps = [s for s in steps if s.get("agent") == only_agent]
    if only_kinds:
        steps = [s for s in steps if s.get("kind") in only_kinds]
    if not steps:
        return '<div class="sent-muted">Aucune étape ne correspond au filtre.</div>'

    out = [CSS]
    for s in steps:
        kind = s.get("kind", "PERCEIVE")
        color = KIND_COLORS.get(kind, COLORS["neutral"])
        label = KIND_LABELS.get(kind, kind)
        cls = "sent-step child" if s.get("parent_id") else "sent-step"
        detail = f'<div class="dt">{e(s.get("detail", ""))}</div>' if s.get("detail") else ""
        out.append(
            f'<div class="{cls}">'
            f'<span class="k" style="background:{color}">{e(label)}</span>'
            f'<span class="t">{e(s.get("title", ""))}</span>'
            f'<span class="a"> — {e(s.get("agent", ""))}</span>'
            f"{detail}</div>"
        )
    return "".join(out)


def execution_log(records: list[dict]) -> str:
    """Journal d'execution : la preuve qu'une action a reellement change le monde."""
    if not records:
        return '<div class="sent-muted">Aucune action exécutée.</div>'

    out = [CSS]
    for r in records:
        ok = r["status"] == "EXECUTED"
        color = COLORS["ok"] if ok else COLORS["bad"]
        badge = "EXÉCUTÉ" if ok else r["status"].replace("_", " ")
        before = r.get("before") or {}
        after = r.get("after") or {}
        delta = ""
        if before or after:
            delta = (
                f'<div class="dt">avant : <code>{e(before)}</code> '
                f'→ après : <code>{e(after)}</code></div>'
            )
        pc = ""
        if r.get("postcondition"):
            mark = "vérifiée" if r.get("postcondition_ok") else "ÉCHEC"
            pc = (f'<div class="dt">post-condition <code>{e(r["postcondition"])}</code> '
                  f': <b>{mark}</b></div>')
        detail = f'<div class="dt">{e(r.get("detail", ""))}</div>' if r.get("detail") else ""
        out.append(
            f'<div class="sent-step" style="border-left-color:{color};'
            f'background:#FFFFFF;color:#111827">'
            f'<span class="k" style="background:{color}">{e(badge)}</span>'
            f'<span class="t" style="color:#111827">{e(r["action"])}</span>'
            f'<span class="a" style="color:#6B7280"> — {e(r["agent"])} · phase {e(r["phase"])} '
            f'· approbation {e(r["approval"])}</span>'
            f'<div class="dt" style="color:#4B5563">{e(r.get("reason", ""))}</div>{delta}{pc}{detail}</div>'
        )
    return "".join(out)


def investigation_card(inv: dict[str, Any], opinion: dict[str, Any] | None = None) -> str:
    """Rend une enquete : les questions posees, les reponses, le verdict.

    C'est ce qui distingue un agent d'un script : on voit l'agent chercher
    avant de conclure, pas seulement reagir.
    """
    sus = sum(1 for a in inv.get("answers", []) if a.get("suspicious"))
    total = len(inv.get("answers", []))
    verdict_color = COLORS["bad"] if inv.get("suspicious") else COLORS["ok"]
    verdict_text = "ALERTE" if inv.get("suspicious") else "RAS"

    rows = []
    for a in inv.get("answers", []):
        color = COLORS["bad"] if a.get("suspicious") else COLORS["ok"]
        mark = "SUSPECT" if a.get("suspicious") else "rassurant"
        rows.append(
            f'<div style="display:flex;gap:10px;align-items:flex-start;'
            f'padding:7px 0;border-bottom:1px solid #F1F5F9">'
            f'<span class="sent-badge" style="background:{color};'
            f'min-width:78px;text-align:center">{e(mark)}</span>'
            f'<div style="flex:1">'
            f'<div style="font-size:13px;font-weight:600;color:#111827">'
            f"{e(a.get('label', ''))}</div>"
            f'<div style="font-size:12px;color:#4B5563;margin-top:2px">'
            f"réponse : <code>{e(a.get('value'))}</code></div>"
            f'<div style="font-size:12px;color:{color};margin-top:2px">'
            f"→ {e(a.get('verdict', ''))}</div>"
            f"</div></div>"
        )

    opinion_block = ""
    if opinion:
        op_color = {
            "alerte": COLORS["bad"], "ras": COLORS["ok"],
            "incertain": COLORS["warn"],
        }.get(opinion.get("opinion"), COLORS["neutral"])
        source = (f"{opinion.get('provider')}/{opinion.get('model')}"
                  f" — {opinion.get('latency_ms', 0)} ms")
        opinion_block = (
            f'<div style="margin-top:12px;padding:10px 12px;border-radius:8px;'
            f'background:#FAF5FF;border-left:3px solid #9333EA;color:#111827">'
            f'<div style="font-size:11px;font-weight:700;color:#9333EA;'
            f'letter-spacing:.04em">AVIS DU MODÈLE (CONSULTATIF)</div>'
            f'<div style="font-size:13px;font-weight:600;color:{op_color};'
            f'margin-top:4px">{e(opinion.get("opinion_label", ""))}</div>'
            f'<div style="font-size:12px;color:#374151;margin-top:3px">'
            f"{e(opinion.get('justification', ''))}</div>"
            f'<div style="font-size:11px;color:#6B7280;margin-top:5px">'
            f"source : {e(source)} · effet : {e(opinion.get('effect', ''))}</div>"
            f"</div>"
        )

    return (
        f'{CSS}<div class="sent-card" style="border-left:4px solid {verdict_color};'
        f'background:#FFFFFF;color:#111827">'
        f'<div style="display:flex;justify-content:space-between;align-items:baseline">'
        f'<h4 style="margin:0;color:#111827">Enquête : {e(inv.get("subject", ""))}</h4>'
        f'<span class="sent-badge" style="background:{verdict_color}">'
        f"{e(verdict_text)}</span></div>"
        f'<div style="margin:4px 0 8px 0;font-size:12px;color:#6B7280">'
        f"{total} question(s) posée(s) au monde avant de conclure</div>"
        + "".join(rows)
        + f'<div style="margin-top:10px;padding:8px 10px;border-radius:6px;'
        f'background:#F1F5F9;color:#111827;font-size:12px">'
        f"<b style=\"color:#111827\">Verdict</b> : "
        f'<span style="color:#374151">{e(inv.get("verdict", ""))}</span></div>'
        + opinion_block
        + "</div>"
    )


def no_effect_log(records: list[dict]) -> str:
    """Actions demandees mais sans effet : la cible etait deja dans l'etat vise.

    C'est ce qui montre qu'un agent qui a deja traite un cas ne reapplique pas.
    """
    if not records:
        return '<div class="sent-muted">Aucune action redondante.</div>'

    out = [CSS]
    for r in records:
        inc = r.get("incident", "?")
        out.append(
            f'<div class="sent-step" style="border-left-color:{COLORS["neutral"]}">'
            f'<span class="k" style="background:{COLORS["neutral"]}">SANS EFFET</span>'
            f'<span class="t">{e(r["action"])}</span>'
            f'<span class="a"> — {e(r["agent"])} · {e(inc)}</span>'
            f'<div class="dt">{e(r.get("detail", ""))}</div>'
            f'<div class="dt">avant/après identiques : '
            f'<code>{e(r.get("before"))}</code></div></div>'
        )
    return "".join(out)


def approval_card(payload: dict) -> str:
    """Carte de validation humaine."""
    lines = "".join(
        f'<div class="dt"><b>{e(k)}</b> : {e(v)}</div>'
        for k, v in payload.items()
        if k not in ("kind", "title") and not isinstance(v, (dict, list))
    )
    return (
        f'{CSS}<div class="sent-approve" style="background:#FFFBEB;color:#111827">'
        f'<h4 style="margin:0 0 8px 0;color:#92400E">{e(payload.get("title", "Approbation"))}</h4>'
        f"{lines}</div>"
    )


def score_bar(score: float, thresholds: dict) -> str:
    """Jauge du score avec les deux seuils visibles."""
    rev = thresholds["reversible"]
    irr = thresholds["irreversible"]
    if score < rev:
        color = COLORS["ok"]
    elif score <= irr:
        color = COLORS["warn"]
    else:
        color = COLORS["bad"]

    return f"""
{CSS}
<div style="margin:6px 0">
  <div style="position:relative;height:26px;background:#F1F5F9;border-radius:8px;overflow:hidden">
    <div style="width:{min(100, max(0, score)):.1f}%;height:100%;background:{color};
                border-radius:8px;transition:width .3s"></div>
    <div style="position:absolute;left:{rev}%;top:0;bottom:0;width:2px;background:#94A3B8"></div>
    <div style="position:absolute;left:{irr}%;top:0;bottom:0;width:2px;background:#94A3B8"></div>
  </div>
  <div style="display:flex;justify-content:space-between;font-size:11px;color:#64748B;margin-top:4px">
    <span>0</span>
    <span>seuil {rev:.0f} : réversible</span>
    <span>seuil {irr:.0f} : irréversible</span>
    <span>100</span>
  </div>
</div>
"""
