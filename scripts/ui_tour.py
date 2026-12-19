"""Parcours de demo automatise : ouvre un incident, le deroule, capture chaque etape.

Usage :
    .venv/Scripts/python.exe scripts/ui_tour.py

Necessite Chrome lance avec --remote-debugging-port=9333 et Streamlit sur 8502.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ui_shot import Browser  # noqa: E402


def log(msg: str) -> None:
    print(f"  {msg}", flush=True)


def main() -> int:
    b = Browser()
    try:
        b.goto("http://127.0.0.1:8502", wait=12)

        # --- 1. ouvrir un incident -------------------------------------
        log("clic : Ouvrir un incident")
        assert b.click_text("Ouvrir un incident", wait=6), "bouton introuvable"
        st = b.state()
        log(f"incidents ouverts -> metriques : {st['metriques'][:3]}")
        b.shot("t1_incident_ouvert.png")

        # --- 2. onglet Incidents, derouler l'attaque --------------------
        log("clic : onglet Incidents")
        b.click_text("Incidents", wait=3)
        b.shot("t2_onglet_incidents.png")

        for n in range(1, 6):
            log(f"clic : etape {n}")
            ok = b.click_text("▶", wait=7)
            if not ok:
                log(f"  bouton etape {n} absent (incident termine ?)")
                break
            # Approuver si une validation humaine est apparue.
            if b.js("document.body.innerText.includes('Approuver')"):
                log("  approbation humaine -> Approuver")
                b.click_text("Approuver", wait=6)
            b.shot(f"t3_etape_{n}.png")

        # --- 3. onglet Alertes ----------------------------------------
        log("clic : onglet Alertes")
        b.click_text("Alertes", wait=4)
        st = b.state()
        log(f"hauteur page : {st['hauteur']}px, erreur : {st['erreur']}")
        b.shot("t4_alertes.png")

        # --- 4. onglet Agents, ouvrir le modal --------------------------
        log("clic : onglet Agents")
        b.click_text("Agents", wait=4)
        b.shot("t5_agents.png")

        log("clic : Voir le raisonnement")
        ok = b.click_text("Voir le raisonnement", wait=5)
        log(f"modal ouvert : {ok}")
        b.shot("t6_modal.png")

        if ok:
            log("clic : onglet Enquetes")
            b.click_text("Enquêtes", wait=4)
            b.shot("t7_enquetes.png")

            log("clic : onglet Actions")
            b.click_text("Actions", wait=3)
            b.shot("t8_modal_actions.png")

        st = b.state()
        print()
        print("ONGLETS :", st["onglets"])
        print("ERREUR  :", st["erreur"])
        return 0 if not st["erreur"] else 1
    finally:
        b.close()


if __name__ == "__main__":
    raise SystemExit(main())
