# Sentinelle

> Hackathon « IA agentique au service de la cyber-résilience ».
> **Tout est simulé et confiné en local. Les montants et durées sont fictifs.**

Un poste d'employé est infecté, l'attaquant monte en privilèges dans l'AD et
détruit l'application bancaire. Sentinelle contient l'attaque, choisit le dernier
état sain, restaure sur une réplique hors du réseau compromis et bascule le
trafic. Puis elle se durcit et rejoue l'attaque, qui échoue.

## Démarrage

```bash
# 1. Le monde et l'attaque seuls, sans aucun agent
.venv/Scripts/python.exe scripts/sim_world_only.py

# 2. La détection et l'effet du durcissement
.venv/Scripts/python.exe scripts/sim_detection.py

# 3. Le scénario complet de bout en bout
.venv/Scripts/python.exe scripts/run_scenario.py

# 4. Les tests
.venv/Scripts/python.exe -m pytest -v
```

## Clé API (optionnel)

La démonstration fonctionne sans aucune clé : la couche de modèles bascule sur
un rendu déterministe. Pour activer MiniMax :

```bash
cp .env.example .env
# renseigner MINIMAX_API_KEY
```

## Documentation

- `ARCHITECTURE.md` — conception détaillée, pourquoi chaque choix
- `AGENT.md` — contexte pour un agent de codage, règles et pièges
- `sentinelle-cas-principal-resilience.md` — le cas de l'équipe

## Principes

- détection par règles déterministes ; le LLM explique, ne décide pas
- réversible = automatique ; irréversible = validation humaine
- les agents lisent, seul l'exécuteur écrit
- snapshots et journal de transactions en ajout seul
- l'orchestrateur et les sauvegardes sont hors du périmètre attaqué
