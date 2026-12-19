"""Interface Sentinelle — 5 ecrans.

Lancement :
    .venv/Scripts/python.exe -m streamlit run ui/app.py

Ecrans :
1. Pilotage  — derouler l'attaque pas a pas, approuver les actions
2. Raisonnement — l'arbre causal de ce que les agents ont pense
3. Execution  — la preuve que les actions ont reellement change le monde
4. Agents    — etat de chaque sous-agent, extensibilite
5. A/B       — comparer une execution avec et sans durcissement
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui import components as C
from ui.session import ATTACK_STEPS, PHASE_LABELS, Session

st.set_page_config(
    page_title="Sentinelle",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------

def get_session() -> Session:
    if "sent" not in st.session_state:
        st.session_state.sent = Session()
        st.session_state.sent.reset_world()
    return st.session_state.sent


S = get_session()


# --------------------------------------------------------------------------
# Barre laterale
# --------------------------------------------------------------------------

with st.sidebar:
    st.markdown("## 🛡️ Sentinelle")
    st.caption("IA agentique pour la cyber-résilience bancaire")
    st.caption("Tout est simulé. Montants et durées fictifs.")

    st.divider()
    st.markdown("### État")
    st.markdown(f"**Phase** : {PHASE_LABELS.get(S.phase, S.phase)}")
    st.markdown(f"**Temps simulé** : {S.world.clock.fmt()}")
    st.markdown(f"**Configuration** : `{S.store.current.version}`")
    st.markdown(f"**Étape d'attaque** : {S.attack_step} / {len(ATTACK_STEPS)}")

    st.divider()
    st.markdown("### Modèles")
    for s in S.llm_status():
        icon = "🟢" if s["available"] else "⚪"
        st.markdown(f"{icon} `{s['provider']}` — {s['model']}")
    if S.llm.config_warnings:
        for w in S.llm.config_warnings:
            st.warning(w)

    st.divider()
    if st.button("🔄 Réinitialiser le monde", use_container_width=True):
        S.reset_world(keep_config=True)
        st.rerun()
    if st.button("↩️ Revenir à la config v1", use_container_width=True):
        S.reset_world(keep_config=False)
        st.rerun()

    st.divider()
    st.caption("Documentation : `ARCHITECTURE.md`, `AGENT.md`")


# --------------------------------------------------------------------------
# En-tete commun
# --------------------------------------------------------------------------

snap = S.state_snapshot()
thresholds = S.store.current.thresholds

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Score de gravité", f"{snap['risk_score']:.0f} / 100")
col2.metric("Comptes intacts", f"{snap['accounts']} / 40",
            delta=f"-{40 - snap['accounts']}" if snap["accounts"] < 40 else None,
            delta_color="inverse")
col3.metric("Soldes", f"{snap['total_balance']:,.0f} €",
            delta=f"{snap['total_balance'] - 40000:,.0f} €" if snap["total_balance"] < 40000 else None,
            delta_color="inverse")
col4.metric("Actions exécutées", len(S.executed))
col5.metric("Trafic", snap["assets"]["traffic_target"])

st.markdown(C.score_bar(snap["risk_score"], thresholds), unsafe_allow_html=True)

if S.pending_approval:
    st.markdown(C.approval_card(S.pending_approval), unsafe_allow_html=True)
    b1, b2, _ = st.columns([1, 1, 3])
    if b1.button("✅ Approuver", type="primary", use_container_width=True):
        S.approve(True)
        st.rerun()
    if b2.button("❌ Refuser", use_container_width=True):
        S.approve(False)
        st.rerun()

st.divider()

# --------------------------------------------------------------------------
# Onglets
# --------------------------------------------------------------------------

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "🎯 Pilotage",
    "🧠 Raisonnement",
    "⚡ Exécution",
    "🤖 Agents",
    "📊 A/B",
])


# --------------------------------------------------------------------------
# 1. Pilotage
# --------------------------------------------------------------------------

with tab1:
    left, right = st.columns([3, 2])

    with left:
        st.markdown("### Topologie")
        st.markdown(
            C.topology(snap, S.agent_activity(), S.attack_step, S.agents_alive()),
            unsafe_allow_html=True,
        )

    with right:
        st.markdown("### Dérouler l'attaque")
        next_step = ATTACK_STEPS[S.attack_step] if S.attack_step < len(ATTACK_STEPS) else None
        if next_step:
            st.info(f"Prochaine étape : **{next_step['label']}**")
        else:
            st.success("Toutes les étapes ont été jouées.")

        c1, c2 = st.columns(2)
        if c1.button("▶️ Étape suivante", type="primary",
                     disabled=next_step is None or bool(S.pending_approval),
                     use_container_width=True):
            S.play_attack_step()
            st.rerun()
        if c2.button("⏩ Tout dérouler", disabled=bool(S.pending_approval),
                     use_container_width=True):
            S.run_full_attack()
            st.rerun()

        st.markdown("### Progression")
        for i, step in enumerate(ATTACK_STEPS, start=1):
            if i <= S.attack_step:
                st.markdown(f"✅ **{step['label']}**")
            else:
                st.markdown(f"⬜ {step['label']}")

        if S.signals:
            st.markdown("### Derniers signaux")
            for s in reversed(S.signals[-5:]):
                level = s["action_level"]
                color = {"surveillance": "⚪", "reversible": "🟠",
                         "irreversible": "🔴"}.get(level, "⚪")
                st.markdown(f"{color} `{s['agent']}` — {s['summary']}")
                if s.get("evidence"):
                    for ev in s["evidence"][:3]:
                        st.caption(f"   · {ev}")

    st.divider()
    st.markdown("### Journal de session")
    if S.log:
        for line in reversed(S.log[-12:]):
            st.markdown(f"`{line}`" if line.startswith(("ETAPE", "APPROBATION")) else line)
    else:
        st.caption("Aucune action encore jouée. Clique sur « Étape suivante ».")


# --------------------------------------------------------------------------
# 2. Raisonnement
# --------------------------------------------------------------------------

with tab2:
    st.markdown("### Chaîne de raisonnement des agents")
    st.caption(
        "Chaque étape est la trace réelle de l'évaluation des règles — "
        "pas une explication générée après coup."
    )

    f1, f2 = st.columns([2, 3])
    agents = ["tous"] + S.registry.ids()
    sel_agent = f1.selectbox("Filtrer par agent", agents)
    all_kinds = sorted({s.get("kind", "PERCEIVE") for s in S.reasoning})
    sel_kinds = f2.multiselect(
        "Filtrer par type d'étape", all_kinds,
        default=all_kinds,
        format_func=lambda k: C.KIND_LABELS.get(k, k),
    )

    st.markdown(
        C.reasoning_tree(
            S.reasoning,
            only_agent=None if sel_agent == "tous" else sel_agent,
            only_kinds=sel_kinds or None,
        ),
        unsafe_allow_html=True,
    )

    if S.llm_calls:
        st.divider()
        st.markdown("### Appels aux modèles")
        for call in S.llm_calls:
            with st.expander(
                f"{call['task']} — {call['provider']} / {call['model']} "
                f"({call['latency_ms']} ms)"
            ):
                if call["fallback_events"]:
                    st.warning("Replis : " + " ; ".join(call["fallback_events"]))
                if call.get("injected_flag"):
                    st.error("Injection de prompt détectée dans les données — traitée comme donnée.")
                st.markdown("**Prompt envoyé**")
                st.code(call["prompt"], language="text")
                st.markdown("**Sortie**")
                st.write(call["output"])

    if S.report:
        st.divider()
        st.markdown("### Rapport d'incident")
        st.markdown(S.report)


# --------------------------------------------------------------------------
# 3. Execution
# --------------------------------------------------------------------------

with tab3:
    st.markdown("### Journal d'exécution")
    st.caption(
        "Une action n'est jamais crue sur parole : la post-condition est relue "
        "dans le monde après chaque exécution."
    )

    if S.blocked:
        st.markdown("#### Bloquées ou rejetées")
        st.markdown(C.execution_log(S.blocked), unsafe_allow_html=True)

    st.markdown("#### Exécutées")
    st.markdown(C.execution_log(S.executed), unsafe_allow_html=True)

    chosen = S.executor.chosen_snapshot
    if chosen or S.executor.snapshot_rejections:
        st.divider()
        st.markdown("### Choix du dernier snapshot sain")
        if chosen:
            st.success(f"Retenu : `{chosen['id']}` (ts = {chosen['ts']:.0f} s, "
                       f"{chosen['row_count']} comptes)")
        if S.executor.snapshot_rejections:
            st.markdown("**Snapshots écartés**")
            for r in S.executor.snapshot_rejections:
                st.markdown(f"- `{r['id']}` — {r['reason']}")
                if r.get("detail"):
                    st.caption(f"   {r['detail']}")

    st.divider()
    st.markdown("### État réel du monde")
    c1, c2 = st.columns(2)
    c1.json(S.world.app.integrity())
    c2.json(snap["assets"])


# --------------------------------------------------------------------------
# 4. Agents
# --------------------------------------------------------------------------

with tab4:
    st.markdown("### Sous-agents enregistrés")
    st.caption(
        "Un agent est un plugin : déposer un fichier dans `sentinelle/agents/` "
        "suffit. Aucun nœud du graphe n'est ajouté."
    )

    for row in S.agent_activity():
        with st.container():
            c1, c2, c3, c4, c5 = st.columns([2, 3, 1, 1, 1])
            c1.markdown(f"**{row['agent']}** · `{row['zone']}`")
            c2.caption(row["description"])
            c3.metric("Signaux", row["signaux"])
            c4.metric("Exécutées", row["executees"])
            c5.metric("Bloquées", row["bloquees"])
            with st.expander("Règles et actions déclarées"):
                st.markdown("**Règles surveillées**")
                for r in row["regles"]:
                    cfg = S.store.current.rule(r)
                    level = cfg.get("action", "?") if cfg else "non configurée"
                    st.markdown(f"- `{r}` → *{level}*")
                st.markdown("**Actions déclarées**")
                for a in row["actions"]:
                    spec = S.executor.whitelist.get(a, {})
                    rev = "réversible, auto" if spec.get("reversible") else "irréversible, validation"
                    st.markdown(f"- `{a}` · phase {spec.get('phase')} · {rev}")

    st.divider()
    st.markdown("### Liste blanche des actions")
    st.caption("L'exécuteur refuse tout ce qui n'est pas dans cette liste.")
    st.json(S.executor.whitelist)


# --------------------------------------------------------------------------
# 5. A/B
# --------------------------------------------------------------------------

with tab5:
    st.markdown("### Comparatif avec / sans durcissement")
    st.caption(
        "Enregistre une exécution, durcis, puis rejoue : la même attaque "
        "avec la même graine doit échouer plus tôt."
    )

    c1, c2, c3 = st.columns(3)

    if c1.button("1️⃣ Enregistrer cette exécution", use_container_width=True):
        S.record_run(f"Exécution {len(S.runs) + 1} ({S.store.current.version})")
        st.rerun()

    if c2.button("2️⃣ Durcir la configuration", use_container_width=True):
        patch = {"group_change_on_standard_account": {"action": "reversible"}}
        new = S.store.apply(patch, "v2")
        S.reset_world(keep_config=True)
        st.success(f"Configuration {new.version} appliquée et rechargée à chaud.")
        st.rerun()

    if c3.button("3️⃣ Rejouer l'attaque", type="primary", use_container_width=True):
        S.reset_world(keep_config=True)
        S.run_full_attack()
        S.record_run(f"Exécution {len(S.runs) + 1} ({S.store.current.version})")
        st.rerun()

    if S.runs:
        st.divider()
        rows = []
        for r in S.runs:
            rows.append({
                "Exécution": r.label,
                "Config": r.security_version,
                "Bloquée à l'étape": r.blocked_at_step or "—",
                "Comptes intacts": f"{r.accounts_left} / 40",
                "Corrompus": r.corrupted,
                "Soldes": f"{r.total_balance:,.0f} €",
                "Score max": f"{r.score_max:.0f}",
                "Actions": r.actions_executed,
                "Bascule": "oui" if r.failover else "non",
            })
        st.dataframe(rows, use_container_width=True, hide_index=True)

        if len(S.runs) >= 2:
            a, b = S.runs[-2], S.runs[-1]
            st.markdown("#### Écart")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Comptes sauvés", f"+{b.accounts_left - a.accounts_left}")
            m2.metric("Soldes préservés", f"{b.total_balance - a.total_balance:,.0f} €")
            m3.metric("Bascule évitée", "oui" if a.failover and not b.failover else "—")
            m4.metric("Actions en moins", a.actions_executed - b.actions_executed)

            st.markdown("#### Courbe du score")
            import pandas as pd
            chart = {}
            for r in S.runs[-2:]:
                chart[r.label] = {h["label"]: h["score"] for h in r.score_history}
            st.line_chart(pd.DataFrame(chart))
    else:
        st.info(
            "Aucune exécution enregistrée. Déroule l'attaque dans l'onglet "
            "« Pilotage », puis clique sur « Enregistrer cette exécution »."
        )
