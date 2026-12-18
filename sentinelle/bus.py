"""Frontiere entre la zone interne et la zone externe.

Mono-processus, cloisonnement LOGIQUE : ce module est la seule porte entre les
deux zones. Il impose trois choses :

1. Sens unique : les signaux remontent de l'interne vers l'externe. L'externe
   n'est jamais accessible en ecriture depuis l'interne.
2. Signature : tout ce qui franchit la porte est signe en HMAC. Un message
   non signe ou mal signe est rejete et journalise.
3. Liste blanche : seules les actions declarees peuvent redescendre vers
   l'interne.

Ce n'est pas une vraie separation reseau. C'est un choix d'ingenierie assume :
les principes (sens unique, signature, liste blanche) sont reels et
demontrables, sans la fragilite de trois conteneurs.
"""

from __future__ import annotations

import os
from collections import deque
from typing import Any

from .types import ActionRequest, Signal, new_id, sign, verify


def _default_key() -> bytes:
    raw = os.environ.get("SENTINELLE_BUS_KEY")
    if raw:
        return raw.encode("utf-8")
    # Cle de demonstration, fixe et locale. En production elle viendrait d'un
    # gestionnaire de secrets et ne serait jamais dans le depot.
    return b"sentinelle-demo-key-2026"


class ZoneGateway:
    """La porte unique entre les deux zones."""

    def __init__(self, key: bytes | None = None):
        self.key = key or _default_key()
        self._signals_to_external: deque[Signal] = deque()
        self._actions_to_internal: deque[ActionRequest] = deque()
        self.rejections: list[dict[str, Any]] = []

    # -- interne -> externe -------------------------------------------------

    def push_signal(self, signal: Signal, from_agent: str) -> bool:
        """Fait remonter un signal vers l'externe. Sens unique, jamais l'inverse."""
        payload = signal.payload()
        if not verify(payload, signal.sig, self.key):
            self._reject("signal", "signature invalide", payload, from_agent)
            return False
        self._signals_to_external.append(signal)
        return True

    def pull_signals(self) -> list[Signal]:
        items = list(self._signals_to_external)
        self._signals_to_external.clear()
        return items

    # -- externe -> interne -------------------------------------------------

    def push_action(self, request: ActionRequest, whitelist: set[str]) -> bool:
        """Fait descendre une demande d'action vers l'interne.

        La liste blanche est fournie par l'executeur : la porte ne connaît pas
        les actions, elle refuse tout ce qui n'y figure pas.
        """
        payload = request.payload()
        if not verify(payload, request.sig, self.key):
            self._reject("action", "signature invalide", payload, request.agent)
            return False
        if request.action not in whitelist:
            self._reject("action", f"action hors liste blanche : {request.action}", payload, request.agent)
            return False
        self._actions_to_internal.append(request)
        return True

    def pull_actions(self) -> list[ActionRequest]:
        items = list(self._actions_to_internal)
        self._actions_to_internal.clear()
        return items

    # -- journal -----------------------------------------------------------

    def _reject(self, kind: str, reason: str, payload: dict[str, Any], who: str) -> None:
        self.rejections.append({
            "id": new_id("rj"),
            "kind": kind,
            "reason": reason,
            "who": who,
            "payload": payload,
        })

    def sign_signal(self, signal: Signal) -> Signal:
        signal.sig = sign(signal.payload(), self.key)
        return signal

    def sign_action(self, request: ActionRequest) -> ActionRequest:
        request.sig = sign(request.payload(), self.key)
        return request
