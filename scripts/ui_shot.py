"""Pilote Chrome en CDP pour verifier le rendu reel de l'interface.

Usage :
    .venv/Scripts/python.exe scripts/ui_shot.py <nom> [--cliquer "texte"] [--attendre 2]

Necessite Chrome lance avec --remote-debugging-port=9333.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.request

os.environ["NO_PROXY"] = "127.0.0.1,localhost"

import websocket  # noqa: E402

CDP = "http://127.0.0.1:9333"


class Browser:
    def __init__(self):
        tabs = json.load(urllib.request.urlopen(f"{CDP}/json/list"))
        self.ws = websocket.create_connection(tabs[0]["webSocketDebuggerUrl"], timeout=45)
        self._id = 0
        self.cmd("Page.enable")
        self.cmd("Runtime.enable")

    def cmd(self, method: str, **params):
        self._id += 1
        self.ws.send(json.dumps({"id": self._id, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self._id:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    def js(self, expr: str):
        r = self.cmd("Runtime.evaluate", expression=expr, returnByValue=True)
        return r.get("result", {}).get("value")

    def goto(self, url: str, wait: float = 12.0) -> None:
        self.cmd("Page.navigate", url=url)
        time.sleep(wait)

    def click_text(self, text: str, wait: float = 2.0) -> bool:
        """Clique sur le premier element dont le texte contient `text`."""
        script = f"""
        (() => {{
          const want = {json.dumps(text)}.toLowerCase();
          const els = Array.from(document.querySelectorAll('button, [role=tab], [role=button]'));
          const el = els.find(e => (e.innerText || '').toLowerCase().includes(want));
          if (!el) return false;
          el.click();
          return true;
        }})()
        """
        ok = self.js(script)
        time.sleep(wait)
        return bool(ok)

    def shot(self, path: str) -> int:
        data = self.cmd("Page.captureScreenshot", format="png")["data"]
        with open(path, "wb") as f:
            f.write(base64.b64decode(data))
        return os.path.getsize(path)

    def state(self) -> dict:
        return json.loads(self.js("""
        JSON.stringify({
          titre: document.title,
          h1: document.querySelector('h1')?.innerText || null,
          onglets: Array.from(document.querySelectorAll('button[role=tab]')).map(b => b.innerText),
          boutons: Array.from(document.querySelectorAll('button')).map(b => b.innerText).filter(Boolean).slice(0, 40),
          metriques: Array.from(document.querySelectorAll('[data-testid="stMetric"]')).map(m => m.innerText.replace(/\\n/g, ' | ')),
          erreur: document.body.innerText.includes('Traceback'),
          hauteur: document.body.scrollHeight
        })
        """))

    def close(self) -> None:
        self.ws.close()


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else "shot"
    b = Browser()
    try:
        b.goto("http://127.0.0.1:8502")
        st = b.state()
        print("TITRE   :", st["titre"])
        print("ONGLETS :", st["onglets"])
        print("METRIQUES:", st["metriques"][:6])
        print("ERREUR  :", st["erreur"])
        size = b.shot(f"{name}.png")
        print(f"CAPTURE : {name}.png ({size} octets)")
    finally:
        b.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
