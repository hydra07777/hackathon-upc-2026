"""Ouvre le modal de l'agent `donnees` et capture ses enquetes.

Usage : .venv/Scripts/python.exe scripts/ui_modal_donnees.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ui_shot import Browser  # noqa: E402


def main() -> int:
    b = Browser()
    try:
        b.goto("http://127.0.0.1:8502", wait=12)

        print("  ouverture d'un incident")
        b.click_text("Ouvrir un incident", wait=6)
        b.click_text("Incidents", wait=3)
        for _ in range(5):
            if not b.click_text("▶", wait=7):
                break
            if b.js("document.body.innerText.includes('Approuver')"):
                b.click_text("Approuver", wait=6)
        # Vider la file d'approbation restante.
        for _ in range(4):
            if b.js("document.body.innerText.includes('Approuver')"):
                b.click_text("Approuver", wait=6)
            else:
                break

        print("  onglet Agents")
        b.click_text("Agents", wait=4)

        # Cible le bouton de l'agent `donnees` : c'est le 2e agent affiche.
        # On identifie les boutons "Voir le raisonnement" dans l'ordre des cartes.
        ok = b.js("""
        (() => {
          const btns = Array.from(document.querySelectorAll('button'))
            .filter(x => x.innerText.includes('Voir le raisonnement'));
          if (btns.length < 2) return btns.length ? 1 : 0;
          btns[1].click();
          return 100 + btns.length;
        })()
        """)
        print(f"  modal donnees ouvert (code {ok})")
        b.shot("m1_modal_donnees.png")

        print("  onglet Enquetes")
        b.click_text("Enquêtes", wait=5)
        b.shot("m2_enquetes.png")

        # Fait defiler le modal pour voir l'avis du modele.
        b.js("""
        (() => {
          const sc = document.querySelector('[data-testid="stDialog"] section')
                  || document.querySelector('section[tabindex]');
          if (sc) sc.scrollTop = 500;
        })()
        """)
        import time
        time.sleep(2)
        b.shot("m3_enquetes_defile.png")

        print("  onglet Raisonnement")
        b.click_text("Raisonnement", wait=4)
        b.shot("m4_raisonnement.png")

        print("  onglet Actions")
        b.click_text("Actions", wait=4)
        b.shot("m5_actions.png")
        return 0
    finally:
        b.close()


if __name__ == "__main__":
    raise SystemExit(main())
