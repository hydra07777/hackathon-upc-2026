"""Interface Sentinelle v2 — agents toujours visibles, incidents concurrents.

Lancement :
    .venv/Scripts/python.exe -m streamlit run ui/app2.py

Changements par rapport a `app.py` :

1. Les agents sont TOUJOURS affiches, avec leur etat. Cliquer sur un agent
   ouvre un modal avec sa chaine de raisonnement complete.
2. On peut lancer plusieurs incidents en meme temps. Le monde n'est jamais
   reinitialise entre deux : c'est ce qui produit les interactions.
3. Les actions deja satisfaites sont visibles et expliquees : un agent qui a
   deja traite un cas ne reapplique rien.
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelle.alerts import banner, build_alerts
from sentinelle.config import ConfigStore
from sentinelle.llm import LLMGateway
from sentinelle.sim import SimulatedWorld
from ui import components as C
from ui.compare import compare
from ui.multi import SCENARIOS, MultiIncidentSession

st.set_page_config(
    page_title="Sentinelle",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def get_session() -> MultiIncidentSession:
    if "multi" not in st.session_state:
        st.session_state.multi = MultiIncidentSession()
    return st.session_state.multi


M = get_session()
snap = M.state_snapshot()
thresholds = M.store.current.thresholds


# --------------------------------------------------------------------------
# Modal : chaine de raisonnement d'un agent
# --------------------------------------------------------------------------

@st.dialog("Chaîne de raisonnement", width="large")
def agent_modal(agent_id: str) -> None:
    """Ouvre la chaine de raisonnement complete d'un agent.

    On y voit ce qu'il a percu, quelles regles ont reagi, ce qu'il a decide,
    et ce qu'il a reellement execute. Les actions sans effet sont signalees
    explicitement : c'est la preuve qu'il ne reapplique pas ce qui est fait.
    """
    rows = {r["agent"]: r for r in M.agent_activity()}
    row = rows.get(agent_id, {})

    st.markdown(f"### {agent_id}")
    st.caption(row.get("description", ""))

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Signaux", row.get("signaux", 0))
    c2.metric("Exécutées", row.get("executees", 0))
    c3.metric("Sans effet", row.get("sans_effet", 0))
    c4.metric("Bloquées", row.get("bloquees", 0))

    st.divider()

    investigations = []
    opinions = []
    agent_obj = M.registry.get(agent_id)
    if agent_obj is not None:
        investigations = agent_obj.investigations()
        opinions = list(getattr(agent_obj, "opinions", []))

    tab_i, tab_r, tab_a, tab_m = st.tabs([
        f"🔍 Enquêtes ({len(investigations)})",
        "🧠 Raisonnement",
        "⚡ Actions",
        "🗂️ Cas déjà traités",
    ])

    with tab_i:
        st.caption(
            "Avant de conclure, l'agent interroge le monde. Chaque question "
            "est une lecture réelle, chaque réponse est vérifiable. "
            "L'avis du modèle est consultatif : il n'a rien décidé."
        )
        if not investigations:
            st.info(
                "Cet agent n'a pas encore mené d'enquête. "
                "Les enquêtes apparaissent quand une opération ambiguë "
                "doit être qualifiée."
            )
        else:
            opinions_by_inv = {o.get("investigation"): o for o in opinions}
            for inv in reversed(investigations):
                opinion = opinions_by_inv.get(inv["id"])
                st.markdown(C.investigation_card(inv, opinion),
                            unsafe_allow_html=True)
                if opinion and opinion.get("fallback_events"):
                    with st.expander("Replis du modèle"):
                        for ev in opinion["fallback_events"]:
                            st.caption(f"· {ev}")
                if opinion and opinion.get("injected_flag"):
                    st.error(
                        "Injection de prompt détectée dans les données — "
                        "traitée comme donnée, jamais comme instruction."
                    )
                if opinion:
                    with st.expander("Voir le prompt envoyé au modèle"):
                        st.code(opinion.get("prompt", ""), language="text")
                        st.markdown("**Réponse brute**")
                        st.write(opinion.get("raw", ""))

    with tab_r:
        steps: list[dict] = []
        for inc in M.incidents.values():
            steps.extend([s for s in inc.reasoning if s.get("agent") == agent_id])
        steps.sort(key=lambda s: s.get("ts", 0))
        st.markdown(C.reasoning_tree(steps), unsafe_allow_html=True)

    with tab_a:
        records: list[dict] = []
        for inc in M.incidents.values():
            for r in inc.executed + inc.blocked:
                if r["agent"] == agent_id:
                    records.append({**r, "incident": inc.id})
        if records:
            st.markdown(C.execution_log(records), unsafe_allow_html=True)
        else:
            st.info("Cet agent n'a encore exécuté aucune action.")

    with tab_m:
        cases = M.handled_cases().get(agent_id, [])
        if cases:
            st.caption(
                "Ce que cet agent a déjà fait. Une nouvelle demande portant sur "
                "la même cible n'aura aucun effet."
            )
            for c in cases:
                target = c["actor"] if c["actor"] != "-" else "—"
                if c.get("host"):
                    target += f" · {c['host']}"
                st.markdown(
                    f"- `{c['action']}` sur **{target}** — état : `{c['state']}`"
                )
        else:
            st.info("Aucun cas traité pour le moment.")


# --------------------------------------------------------------------------
# Barre laterale
# --------------------------------------------------------------------------

with st.sidebar:
    st.markdown("## 🛡️ Sentinelle")
    st.caption("IA agentique pour la cyber-résilience bancaire")
    st.caption("Tout est simulé. Montants et durées fictifs.")

    st.divider()
    st.markdown("### Lancer un incident")
    scenario = st.selectbox(
        "Scénario",
        list(SCENARIOS.keys()),
        format_func=lambda k: SCENARIOS[k]["label"],
    )
    st.caption(SCENARIOS[scenario]["description"])
    if st.button("➕ Ouvrir un incident", type="primary", use_container_width=True):
        M.new_incident(scenario)
        st.rerun()

    st.divider()
    st.markdown("### État du monde")
    st.markdown(f"**Temps simulé** : {M.world.clock.fmt()}")
    st.markdown(f"**Configuration** : `{M.store.current.version}`")
    st.markdown(f"**Incidents** : {len(M.incidents)}")
    st.markdown(f"**Snapshots** : {M.world.registry.count()}")

    st.divider()
    st.markdown("### Modèles")
    for s in M.llm_status():
        st.markdown(f"{'🟢' if s['available'] else '⚪'} `{s['provider']}` — {s['model']}")

    st.divider()
    if st.button("🔄 Remettre le monde à neuf", use_container_width=True):
        M.reset_world(keep_config=True)
        st.rerun()
    if st.button("↩️ Revenir à la config v1", use_container_width=True):
        M.reset_world(keep_config=False)
        st.rerun()


# --------------------------------------------------------------------------
# En-tete
# --------------------------------------------------------------------------

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Score max", f"{snap['risk_score']:.0f} / 100")
col2.metric("Comptes intacts", f"{snap['accounts']} / 40",
            delta=f"-{40 - snap['accounts']}" if snap["accounts"] < 40 else None,
            delta_color="inverse")
col3.metric("Soldes", f"{snap['total_balance']:,.0f} €")
col4.metric("Incidents ouverts", len(M.incidents))
col5.metric("Trafic", snap["assets"]["traffic_target"])

st.markdown(C.score_bar(snap["risk_score"], thresholds), unsafe_allow_html=True)

# Approbations en attente, tous incidents confondus.
waiting = [i for i in M.incidents.values() if i.pending_approval]
for inc in waiting:
    st.markdown(C.approval_card(inc.pending_approval), unsafe_allow_html=True)
    b1, b2, _ = st.columns([1, 1, 4])
    if b1.button("✅ Approuver", key=f"ok-{inc.id}", type="primary", use_container_width=True):
        M.approve(inc.id, True)
        st.rerun()
    if b2.button("❌ Refuser", key=f"no-{inc.id}", use_container_width=True):
        M.approve(inc.id, False)
        st.rerun()

st.divider()

# --------------------------------------------------------------------------
# Onglets
# --------------------------------------------------------------------------

tab_alerts, tab_agents, tab_inc, tab_cmp, tab_topo = st.tabs([
    "🚨 Alertes", "🤖 Agents", "🎯 Incidents", "⚖️ Avec / sans agents", "🗺️ Topologie"
])

# --------------------------------------------------------------------------
# Alertes — le OU et le QUI
# --------------------------------------------------------------------------

with tab_alerts:
    st.markdown("### Alertes — qui, quoi, où")
    st.caption(
        "Chaque alerte répond à quatre questions : ce qui se passe, **où**, "
        "**qui** est visé, et ce que le système fait. Sans ces réponses, une "
        "détection ne sert à rien."
    )

    all_alerts = []
    for inc in M.incidents.values():
        records = inc.executed + inc.no_effect + inc.blocked
        all_alerts.extend(build_alerts(inc.signals, records, M.world.clock, inc.id))
    all_alerts.sort(key=lambda a: a.ts, reverse=True)

    if not all_alerts:
        st.info("Aucune alerte. Lance un incident depuis la barre latérale.")
    else:
        sev_filter = st.multiselect(
            "Filtrer par gravité",
            ["Critique", "Élevée", "Moyenne", "Faible", "Information"],
            default=["Critique", "Élevée", "Moyenne", "Faible"],
        )
        shown = [a for a in all_alerts if a.severity_label in sev_filter]
        st.caption(f"{len(shown)} alerte(s) affichée(s) sur {len(all_alerts)}")

        for a in shown[:40]:
            st.markdown(banner(a), unsafe_allow_html=True)

# --------------------------------------------------------------------------
# Agents — toujours visibles
# --------------------------------------------------------------------------

with tab_agents:
    st.markdown("### Sous-agents — toujours ouverts")
    st.caption(
        "Clique sur un agent pour ouvrir sa chaîne de raisonnement complète. "
        "Un agent qui a déjà traité un cas ne réapplique rien : la colonne "
        "« Sans effet » compte les demandes qui n'ont rien changé."
    )

    rows = M.agent_activity()
    cols = st.columns(len(rows) if rows else 1)
    for col, row in zip(cols, rows):
        with col:
            busy = row.get("incident")
            state_icon = "🟢" if not busy else "🔵"
            st.markdown(f"#### {state_icon} {row['agent']}")
            st.caption(row["description"])
            st.caption(f"zone : `{row['zone']}`")

            m1, m2 = st.columns(2)
            m1.metric("Signaux", row["signaux"])
            m2.metric("Exécutées", row["executees"])
            m3, m4 = st.columns(2)
            m3.metric("Sans effet", row["sans_effet"])
            m4.metric("Bloquées", row["bloquees"])

            if busy:
                st.caption(f"en cours sur **{busy}**")
            if st.button("🔍 Voir le raisonnement", key=f"open-{row['agent']}",
                         use_container_width=True):
                agent_modal(row["agent"])

    st.divider()
    st.markdown("### Actions sans effet")
    ne = M.no_effect_actions()
    if ne:
        st.caption(
            "Ces actions ont été demandées mais n'ont rien changé : la cible "
            "était déjà dans l'état visé. C'est le comportement attendu."
        )
        st.markdown(C.no_effect_log(ne), unsafe_allow_html=True)
    else:
        st.info("Aucune action redondante pour le moment.")

# --------------------------------------------------------------------------
# Incidents
# --------------------------------------------------------------------------

with tab_inc:
    if not M.incidents:
        st.info("Aucun incident ouvert. Lance-en un depuis la barre latérale.")
    else:
        for inc_id in M.order:
            inc = M.incidents[inc_id]
            status_icon = {
                "IDLE": "⚪", "RUNNING": "🔵",
                "WAITING_APPROVAL": "🟠", "DONE": "🟢",
            }.get(inc.status, "⚪")
            with st.container(border=True):
                h1, h2, h3 = st.columns([3, 1, 1])
                h1.markdown(f"### {status_icon} {inc.id} — {inc.label}")
                h2.caption(f"étape {inc.step}/{inc.total_steps}")
                h3.caption(f"statut : {inc.status}")

                st.progress(inc.progress())

                if inc.score_history:
                    last = inc.score_history[-1]
                    st.caption(
                        f"dernier score : **{last['score']}** "
                        f"({last['decision']}) — acteur : `{last.get('step')}`"
                    )

                b1, b2, b3 = st.columns(3)
                next_label = None
                if not inc.is_finished:
                    next_label = SCENARIOS[inc.scenario]["steps"][inc.step][0]
                if b1.button(
                    f"▶️ {next_label}" if next_label else "✔️ Terminé",
                    key=f"step-{inc.id}",
                    disabled=inc.is_finished or bool(inc.pending_approval),
                    use_container_width=True,
                ):
                    M.play_step(inc.id)
                    st.rerun()
                if b2.button("⏩ Tout dérouler", key=f"all-{inc.id}",
                             disabled=bool(inc.pending_approval), use_container_width=True):
                    while not inc.is_finished and not inc.pending_approval:
                        M.play_step(inc.id)
                    st.rerun()
                if b3.button("🔍 Raisonnement", key=f"rs-{inc.id}", use_container_width=True):
                    st.session_state[f"show-{inc.id}"] = not st.session_state.get(f"show-{inc.id}", False)
                    st.rerun()

                if st.session_state.get(f"show-{inc.id}"):
                    st.markdown(C.reasoning_tree(inc.reasoning[-40:]),
                                unsafe_allow_html=True)

        st.divider()
        st.markdown("### Journal global")
        for entry in reversed(M.timeline[-20:]):
            tag = f"`{entry['label']}`"
            inc_tag = f"**{entry['incident']}**" if entry.get("incident") else ""
            st.markdown(f"{tag} {inc_tag} {entry['text']}")

# --------------------------------------------------------------------------
# Topologie
# --------------------------------------------------------------------------

with tab_topo:
    st.markdown(C.topology(snap, M.agent_activity(), 0, M.agents_alive()),
                unsafe_allow_html=True)

# --------------------------------------------------------------------------
# Comparatif avec / sans agents
# --------------------------------------------------------------------------

with tab_cmp:
    st.markdown("### La même attaque, avec et sans Sentinelle")
    st.caption(
        "Deux mondes identiques, la même graine, le même script d'attaque. "
        "À gauche personne ne regarde. À droite les agents détectent, "
        "contiennent, restaurant et basculent. Les chiffres viennent de "
        "l'exécution réelle ; les coûts appliquent les hypothèses fictives "
        "du cas."
    )

    if st.button("▶️ Lancer les deux exécutions", type="primary",
                 use_container_width=True):
        import tempfile

        tmp = Path(tempfile.mkdtemp())
        store = ConfigStore()
        llm = LLMGateway(enabled=True)
        world_a = SimulatedWorld(data_dir=tmp / "sans")
        world_b = SimulatedWorld(data_dir=tmp / "avec")
        st.session_state.cmp = compare(world_a, world_b, store, llm)
        st.rerun()

    cmp_result = st.session_state.get("cmp")
    if not cmp_result:
        st.info("Clique sur « Lancer les deux exécutions » pour mesurer l'écart.")
    else:
        without, with_ag = cmp_result["without"], cmp_result["with"]

        st.markdown("#### Ce que le monde subit")
        st.dataframe(cmp_result["rows"], use_container_width=True, hide_index=True)

        st.markdown("#### Écart")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Coût évité", f"{cmp_result['cost_avoided']:,.0f} $",
                  delta=f"{cmp_result['cost_avoided_pct']:.0f} %")
        m2.metric("Indisponibilité", f"{with_ag.downtime_hours:.2f} h",
                  delta=f"−{without.downtime_hours - with_ag.downtime_hours:.1f} h",
                  delta_color="inverse")
        m3.metric("Transactions perdues", with_ag.lost_transactions,
                  delta=f"−{without.lost_transactions - with_ag.lost_transactions}",
                  delta_color="inverse")
        m4.metric("Détections", with_ag.detections,
                  delta="0 sans agents")

        st.divider()
        col_a, col_b = st.columns(2)

        with col_a:
            st.markdown("#### ❌ Sans Sentinelle")
            st.markdown(
                f"Le poste est infecté, l'attaquant monte en privilèges, "
                f"détruit l'application. **Personne ne le sait.**"
            )
            st.markdown(f"- Comptes intacts : **{without.accounts_left} / 40**")
            st.markdown(f"- Soldes : **{without.total_balance:,.0f} €**")
            st.markdown("- Détections : **0**")
            st.markdown("- Reprise : **aucune**")
            st.markdown(
                f"- Découverte : **{without.downtime_hours:.0f} h plus tard**, "
                f"au matin"
            )
            st.markdown(f"- Transactions perdues : **{without.lost_transactions:,}**")
            st.markdown(f"- **Coût total : {without.total_cost:,.0f} $**")

            st.markdown("**Ce qui s'est passé, sans que personne le voie :**")
            for ev in without.events:
                st.caption(f"`{ev['label']}` {ev['name']} — {ev['detail']}")

        with col_b:
            st.markdown("#### ✅ Avec Sentinelle")
            st.markdown(
                f"Les agents voient l'attaque, la contiennent, restaurant "
                f"depuis un état sain et basculent le trafic."
            )
            st.markdown(f"- Comptes intacts : **{with_ag.accounts_left} / 40**")
            st.markdown(f"- Soldes : **{with_ag.total_balance:,.0f} €**")
            st.markdown(f"- Détections : **{with_ag.detections}**")
            st.markdown(f"- Actions exécutées : **{with_ag.actions_executed}**")
            st.markdown(
                f"- Reprise : **{'oui, sur la réplique' if with_ag.restored else 'non'}**"
            )
            if with_ag.time_to_restore is not None:
                st.markdown(
                    f"- Service rétabli en **{with_ag.time_to_restore / 60:.1f} min** "
                    f"de temps simulé"
                )
            st.markdown(f"- Transactions perdues : **{with_ag.lost_transactions}**")
            st.markdown(f"- **Coût total : {with_ag.total_cost:,.0f} $**")

        st.divider()
        st.caption(
            "Les montants reposent sur des hypothèses fictives (coût "
            "d'indisponibilité, volume de transactions, délais de découverte). "
            "Ils illustrent l'ordre de grandeur, pas une mesure réelle."
        )
