"""Orchestrateur : correlation, score, plan ordonne, validation humaine.

L'orchestrateur vit cote EXTERNE. Il ne touche jamais directement le monde :
il passe par l'executeur, qui est le seul a avoir le droit d'ecrire.
"""

from .graph import SentinelleGraph, SentinelleState

__all__ = ["SentinelleGraph", "SentinelleState"]
