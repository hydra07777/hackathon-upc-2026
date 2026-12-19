"""Scenario complet : attaque -> detection -> confinement -> reprise -> durcissement.

C'est la demonstration de bout en bout du cas principal. Le script tourne sans
interface : il suffit a prouver que la boucle complete fonctionne.

    .venv/Scripts/python.exe scripts/run_scenario.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelle.agents.base import ReadOnlyWorldView
from sentinelle.agents.registry import AgentRegistry
from sentinelle.attacker import STEP_DELAYS_S, ScriptedAttacker
from sentinelle.bus import ZoneGateway
from sentinelle.config import ConfigStore
from sentinelle.executor import ActionExecutor
from sentinelle.llm import LLMGateway
from sentinelle.orchestrator.graph import SentinelleGraph
from sentinelle.sim import SimulatedWorld


def build(world, store, enabled_llm=True):
    llm = LLMGateway(enabled=enabled_llm)
    registry = AgentRegistry(store.current, llm)
    gateway = ZoneGateway()
    executor = ActionExecutor(world, registry, gateway)
    graph = SentinelleGraph(world, store, registry, executor, gateway, llm)
    return registry, gateway, executor, llm, graph


def show_reasoning(steps, label="Chaine de raisonnement"):
    print(f"\n  --- {label} ---")
    for s in steps:
        indent = "    " if not s.get("parent_id") else "      "
        print(f"{indent}[{s['kind']:9s}] {s['agent']:14s} {s['title']}")
        if s.get("detail"):
            print(f"{indent}           {s['detail']}")


def show_actions(records):
    print("\n  --- Journal d'execution ---")
    for r in records:
        mark = "OK " if r["status"] == "EXECUTED" else "NON"
        print(f"    [{mark}] {r['phase']:9s} {r['action']:28s} par {r['agent']:9s} "
              f"-> {r['status']}")
        if r.get("before") or r.get("after"):
            print(f"          avant={r['before']} apres={r['after']}")
        if r.get("postcondition"):
            print(f"          post-condition '{r['postcondition']}' : "
                  f"{'verifiee' if r['postcondition_ok'] else 'ECHEC'}")
        if r.get("detail"):
            print(f"          {r['detail']}")


def main() -> int:
    store = ConfigStore()
    world = SimulatedWorld()
    registry, gateway, executor, llm, graph = build(world, store)

    print("=" * 74)
    print("  SENTINELLE - scenario complet (tout est simule, montants fictifs)")
    print("=" * 74)
    print(f"\n  Configuration : {store.current.version}")
    print(f"  Agents        : {', '.join(registry.ids())}")
    print(f"  Graine        : {ScriptedAttacker().seed}")
    print("\n  Modeles disponibles :")
    for s in llm.status():
        print(f"    - {s['provider']:9s} {s['model']:16s} "
              f"{'disponible' if s['available'] else 'indisponible'} ({s['reason']})")

    world.reset()
    attacker = ScriptedAttacker()
    world.take_snapshot("SNAP-INITIAL")
    world.clock.advance(120)
    world.take_snapshot("SNAP-AVANT-ATTAQUE")

    # ---- phase d'attaque, cycle par cycle --------------------------------
    print("\n" + "=" * 74)
    print("  PHASE 1 : ATTAQUE")
    print("=" * 74)

    fns = [
        lambda: attacker.compromise_endpoint(world.clock, world.workstation, world.emit),
        lambda: attacker.enumerate_directory(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.escalate_privileges(world.clock, world.directory, world.emit),
        lambda: attacker.lateral_to_app(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.destroy_app(world.clock, world.app, world.emit,
                                     directory=world.directory),
    ]

    thread = "incident-1"
    state = {}
    for i, fn in enumerate(fns):
        if i > 0:
            world.clock.advance(STEP_DELAYS_S[i])
        res = fn()
        print(f"\n  >> etape {res.step} [{world.clock.fmt()}] {res.name}")
        print(f"     {res.detail}")

        graph.reset_cycle()
        state = graph.run_until_interrupt(thread)
        show_reasoning(state.get("reasoning", [])[-6:])
        print(f"     score={state.get('score')} decision={state.get('decision')}")

        # Une reprise peut necessiter plusieurs approbations successives :
        # restauration+bascule, rattrapage, puis durcissement.
        guard = 0
        while True:
            pending = graph.pending_interrupt(thread)
            if not pending:
                break
            guard += 1
            if guard > 5:
                print("  !! trop d'approbations enchainees : arret")
                break
            print(f"\n  !! APPROBATION HUMAINE REQUISE ({pending['kind']})")
            print(f"     {pending['title']}")
            print(f"     {pending['consequence']}")
            state = graph.resume(thread, approved=True)
            show_reasoning(state.get("reasoning", [])[-3:])

    print("\n" + "=" * 74)
    print("  PHASE 2 : ETAT APRES TRAITEMENT")
    print("=" * 74)
    show_actions(state.get("executed", []))
    if state.get("blocked"):
        print("\n  Actions bloquees :")
        show_actions(state["blocked"])

    print(f"\n  Phase finale       : {state.get('phase')}")
    print(f"  Snapshot retenu    : {state.get('snapshot_id')}")
    print(f"  Rejets de snapshot : {state.get('snapshot_rejections')}")
    print(f"  Trafic             : {world.app.traffic_target()}")
    print(f"  Configuration      : {state.get('security_version')}")
    print(f"  Appels LLM         : {len(state.get('llm_calls', []))}")
    for c in state.get("llm_calls", []):
        print(f"    - {c['task']:13s} {c['provider']:9s} {c['model']:14s} "
              f"{c['latency_ms']} ms  replis={c['fallback_events']}")

    print("\n  --- Rapport d'incident ---")
    print("\n".join("    " + line for line in (state.get("report") or "").splitlines()))

    # ---- rejeu apres durcissement ----------------------------------------
    # On applique explicitement le durcissement au lieu de lire la config
    # ambiante : le script doit montrer l'ecart v1 -> v2, pas dependre de
    # l'etat du disque.
    store.apply({"group_change_on_standard_account": {"action": "reversible"}}, "v2")

    print("\n" + "=" * 74)
    print("  PHASE 3 : REJEU APRES DURCISSEMENT")
    print("=" * 74)
    print(f"  Configuration active : {store.current.version}")
    rule = store.current.rules["group_change_on_standard_account"]
    print(f"  group_change_on_standard_account -> action={rule['action']}")

    world.reset()
    attacker2 = ScriptedAttacker()
    world.take_snapshot("SNAP-INITIAL")
    registry2 = AgentRegistry(store.current, llm)
    gateway2 = ZoneGateway()
    executor2 = ActionExecutor(world, registry2, gateway2)
    graph2 = SentinelleGraph(world, store, registry2, executor2, gateway2, llm)
    view = ReadOnlyWorldView(world)

    blocked_at = None
    for i, fn in enumerate([
        lambda: attacker2.compromise_endpoint(world.clock, world.workstation, world.emit),
        lambda: attacker2.enumerate_directory(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker2.escalate_privileges(world.clock, world.directory, world.emit),
    ]):
        if i > 0:
            world.clock.advance(STEP_DELAYS_S[i])
        res = fn()
        events = world.drain_events()
        executed_any = False
        for agent in registry2.all():
            sigs = agent.sense(view, events)
            for req in agent.reactions(sigs, world.clock.now()):
                gateway2.sign_action(req)
                rec = executor2.execute(req)
                if rec.status == "EXECUTED":
                    executed_any = True
                    print(f"  etape {res.step} [{world.clock.fmt()}] {res.name}")
                    print(f"     ACTION {rec.action} par {rec.agent} -> {rec.status}")
        if executed_any and blocked_at is None:
            blocked_at = res.step

    print(f"\n  Attaque bloquee a l'etape : {blocked_at}")
    print(f"  Comptes restants         : {world.app.account_count()}/40")
    print(f"  Comptes corrompus        : {world.app.corrupted_count()}")
    print(f"  Service                  : {world.app.service()}")

    store.reset()
    ok = blocked_at is not None and world.app.account_count() == 40
    print("\n" + "=" * 74)
    print("  RESULTAT :", "OK - boucle complete fonctionnelle" if ok else "ECHEC")
    print("=" * 74)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
