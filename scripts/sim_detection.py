"""Verifie que les sous-agents detectent l'attaque et demandent les bonnes actions.

Deuxieme brique : le monde tourne, l'attaque aboutit. On verifie ici que les
agents la voient, qu'ils restent dans leur role (aucune ecriture), et que le
durcissement v1 -> v2 change reellement le resultat.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelle.agents.base import ReadOnlyWorldView
from sentinelle.agents.registry import AgentRegistry
from sentinelle.attacker import STEP_DELAYS_S, ScriptedAttacker
from sentinelle.bus import ZoneGateway
from sentinelle.config import ConfigStore
from sentinelle.executor import ActionExecutor
from sentinelle.sim import SimulatedWorld
from sentinelle.types import ReasoningStep, Signal


def sense_all(registry: AgentRegistry, view: ReadOnlyWorldView, events: list[dict]):
    """Un cycle de perception : chaque agent lit, evalue, emet. Aucun n'ecrit."""
    all_signals: list[Signal] = []
    all_steps: list[ReasoningStep] = []
    for agent in registry.all():
        sigs = agent.sense(view, events)
        all_signals.extend(sigs)
        all_steps.extend(agent.take_steps())
    return all_signals, all_steps


def run(world: SimulatedWorld, config, registry: AgentRegistry, verbose: bool = True):
    """Fait tourner l'attaque et EXECUTE les actions demandees.

    Sans execution, on ne voit pas l'effet du durcissement : en v2, la regle
    de changement de groupe declenche l'isolation du poste a l'etape 3, ce qui
    bloque le mouvement lateral.
    """
    world.reset()
    attacker = ScriptedAttacker()
    world.take_snapshot("SNAP-INITIAL")

    view = ReadOnlyWorldView(world)
    gateway = ZoneGateway()
    executor = ActionExecutor(world, registry, gateway)
    timeline = []

    fns = [
        lambda: attacker.compromise_endpoint(world.clock, world.workstation, world.emit),
        lambda: attacker.enumerate_directory(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.escalate_privileges(world.clock, world.directory, world.emit),
        lambda: attacker.lateral_to_app(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.destroy_app(world.clock, world.app, world.emit),
    ]

    for i, fn in enumerate(fns):
        if i > 0:
            world.clock.advance(STEP_DELAYS_S[i])
        res = fn()
        events = world.drain_events()
        signals, steps = sense_all(registry, view, events)

        # Les reactions partent des regles qui ont reagi, puis sont EXECUTEES.
        requests = []
        for agent in registry.all():
            agent_sigs = [s for s in signals if s.agent == agent.agent_id]
            requests.extend(agent.reactions(agent_sigs, world.clock.now()))

        executed = []
        for req in requests:
            gateway.sign_action(req)
            rec = executor.execute(req)
            if rec.status == "EXECUTED":
                executed.append(rec.action)

        timeline.append({
            "step": res.step,
            "label": res.name,
            "ts": world.clock.fmt(),
            "signals": [(s.agent, s.rule, s.action_level) for s in signals],
            "requests": [(r.agent, r.action, r.phase) for r in requests],
            "executed": executed,
            "steps": len(steps),
        })

        if verbose:
            print(f"\n--- etape {res.step} [{world.clock.fmt()}] {res.name} ---")
            print(f"    {res.detail}")
            for s in signals:
                print(f"    SIGNAL  {s.agent:9s} {s.rule:38s} action={s.action_level}")
            for r in requests:
                print(f"    DEMANDE {r.agent:9s} {r.action:30s} phase={r.phase}")
            for a in executed:
                print(f"    EXECUTE {a}")
            if not signals:
                print("    (aucun signal)")
            print(f"    etat : poste={world.workstation.network} "
                  f"compte={world.directory.status('jdupont')} "
                  f"app={world.app.service()} comptes={world.app.account_count()}")

    return timeline


def main() -> int:
    store = ConfigStore()
    world = SimulatedWorld()
    registry = AgentRegistry(store.current, None)

    print("=== Agents enregistres ===")
    for m in registry.manifests():
        print(f"  {m['id']:9s} zone={m['zone']:8s} regles={len(m['rules'])} "
              f"actions={len(m['actions'])}")
    print(f"  liste blanche : {sorted(registry.action_whitelist())}")
    print(f"  reversibles   : {sorted(registry.reversible_actions())}")
    print(f"  irreversibles : {sorted(registry.irreversible_actions())}")
    if registry.errors:
        print(f"  ERREURS : {registry.errors}")

    print("\n\n########## RUN 1 : configuration v1 ##########")
    run(world, store.current, registry)
    print(f"\n  v1 -> comptes restants {world.app.account_count()}/40, "
          f"corrompus {world.app.corrupted_count()}, "
          f"solde {world.app.total_balance():,.2f}")

    print("\n\n########## RUN 2 : apres durcissement v2 ##########")
    changes = {"group_change_on_standard_account": {"action": "reversible"}}
    new_cfg = store.apply(changes, "v2")
    print(f"  v{new_cfg.version} appliquee ; "
          f"group_change_on_standard_account = "
          f"{new_cfg.action_level('group_change_on_standard_account').value}")

    registry2 = AgentRegistry(new_cfg, None)
    run(world, new_cfg, registry2)
    print(f"\n  v2 -> comptes restants {world.app.account_count()}/40, "
          f"corrompus {world.app.corrupted_count()}, "
          f"solde {world.app.total_balance():,.2f}")

    store.reset()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
