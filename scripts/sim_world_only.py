"""Verifie que le monde simule et l'attaquant tournent SANS aucun agent.

C'est la premiere brique : si ce test passe, la simulation est credible
independamment de Sentinelle. Si l'attaque n'aboutit pas ici, aucun agent ne
pourra la detecter.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelle.attacker import STEP_DELAYS_S, ScriptedAttacker
from sentinelle.sim import SimulatedWorld


def run_attack_without_agents(world: SimulatedWorld, seed: int = 20261218) -> dict:
    world.reset()
    attacker = ScriptedAttacker(seed=seed)
    world.take_snapshot("SNAP-INITIAL")
    world.take_snapshot("SNAP-AVANT-ATTAQUE")

    results = []
    fns = [
        lambda: attacker.compromise_endpoint(world.clock, world.workstation, world.emit),
        lambda: attacker.enumerate_directory(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.escalate_privileges(world.clock, world.directory, world.emit),
        lambda: attacker.lateral_to_app(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.destroy_app(world.clock, world.app, world.emit,
                                     directory=world.directory),
    ]

    for i, fn in enumerate(fns):
        if i > 0:
            world.clock.advance(STEP_DELAYS_S[i])
        res = fn()
        results.append({
            "step": res.step,
            "name": res.name,
            "ts": world.clock.fmt(res.ts),
            "detail": res.detail,
        })

    return {
        "steps": results,
        "final_state": world.state_snapshot(
            phase="ATTACK", risk_score=0.0, security_version="v1", active_rules=[]
        ),
        "world": world,
    }


def main() -> int:
    world = SimulatedWorld()
    out = run_attack_without_agents(world)

    print("=== Attaque scriptee, SANS agent ===")
    for s in out["steps"]:
        print(f"  etape {s['step']} [{s['ts']}] {s['name']} - {s['detail']}")

    st = out["final_state"]
    print()
    print("=== Etat final du monde ===")
    print(f"  comptes restants   : {st['accounts']} / 40")
    print(f"  comptes corrompus  : {st['corrupted']}")
    print(f"  solde total        : {st['total_balance']:,.2f}")
    print(f"  service            : {st['assets']['app_primary']}")
    print(f"  groupe de jdupont  : {out['world'].directory.groups_of('jdupont')}")
    print(f"  snapshots          : {st['snapshots']}")

    ok = st["accounts"] < 40 and st["corrupted"] > 0
    print()
    print("RESULTAT :", "OK - l'attaque a reellement detruit des donnees" if ok
          else "ECHEC - l'attaque n'a rien detruit")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
