# AGENT.md — contexte pour un agent de codage

Projet : **Sentinelle**, hackathon « IA agentique au service de la cyber-résilience ».
Cas principal : utilisateur infecté → escalade AD → destruction de l'application
bancaire → restauration du dernier snapshot sain sur une réplique externe →
bascule → durcissement → rejeu.

**Tout est simulé et confiné en local. Les montants et durées sont fictifs.**

---

## Environnement

- Windows 11, shell **bash (git-bash)** — pas PowerShell. Utiliser `ls`, `grep`, `$VAR`.
- Python 3.11 dans `.venv` — toujours `.venv/Scripts/python.exe`, jamais `python` seul.
- `uv` est installé. `pip` pointe sur un autre Python : ne pas l'utiliser.
- LangGraph 1.3.5, langchain-core 1.9.5, openai 3.74, streamlit 1.68, pytest 9.2.
- Chemins natifs pour les outils natifs : `C:/Users/...`, pas `/c/Users/...`.

```bash
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe scripts/run_scenario.py
```

---

## Règles de conception — ne pas les enfreindre

1. **Détection par règles déterministes.** Le LLM corrèle, explique, propose et
   rédige. Il ne décide jamais d'une action. Aucun LLM dans un chemin d'action.

2. **Réversible = automatique et immédiat. Irréversible = validation humaine.**
   La réversibilité est une propriété de l'ACTION, déclarée dans le plugin de
   l'agent, pas de la règle.

3. **Les agents n'écrivent jamais dans le monde.** Ils reçoivent un
   `ReadOnlyWorldView` (copies, pas les objets vivants) et émettent des
   `ActionRequest`. Seul `ActionExecutor` écrit.

4. **Tout passe par `ZoneGateway`.** Signature HMAC, sens unique, liste blanche.
   Ne jamais court-circuiter la porte, même pour un test.

5. **La post-condition est relue, jamais crue.** Après chaque action,
   l'exécuteur relit l'état réel. Une action qui ne change rien doit échouer.

6. **Ordre des phases imposé** : CONTAIN → ROTATE → RESTORE → FAILOVER →
   CATCHUP → VERIFY → HARDEN. Basculer avant d'avoir tourné les secrets laisse
   l'attaquant détruire aussi la réplique. L'exécuteur refuse, avec le message
   listant toute la chaîne manquante.

7. **Snapshots et journal de transactions en ajout seul.** Le registre
   n'expose ni suppression ni modification. La banque *pousse* ; l'externe ne
   peut jamais être atteint en écriture depuis l'interne.

8. **Un agent n'est pas un nœud du graphe.** Le graphe a des phases fixes, les
   agents sont des plugins. Ne jamais ajouter un nœud par agent.

9. **Le durcissement est dérivé de la trace, pas scripté.** L'orchestrateur
   cherche le premier signal qui existait sans déclencher d'action. Ne jamais
   écrire une configuration v2 à l'avance.

10. **Le temps est simulé.** Utiliser `world.clock`, jamais `time.time()`, pour
    tout ce qui touche au raisonnement. Deux exécutions de même graine doivent
    produire la même chronologie.

---

## Pièges connus — déjà payés

- **`interrupt()` re-exécute le nœud depuis le début.** Ne jamais mettre d'action
  à effet de bord avant un `interrupt()` dans le même nœud. Le nœud d'approbation
  est pur ; l'exécution est dans le nœud suivant.

- **La reprise ne doit partir qu'une fois.** `route_after_contain` vérifie si un
  snapshot a déjà été choisi. Sans ce garde-fou, chaque cycle d'attaque refait
  la restauration et la bascule — une double bascule est un incident en soi.

- **Windows verrouille SQLite.** Fermer les connexions avant `unlink()` dans
  `world.reset()`, sinon `PermissionError: [WinError 32]`.

- **`from .types import` dans `orchestrator/graph.py`** : le fichier est un
  niveau plus bas, donc `from ..types import`.

- **`get_stream_writer` ne fonctionne pas en async sous Python < 3.11.** Le
  projet est en 3.11, c'est bon, mais ne pas redescendre.

- **`configurable_fields="any"` est interdit.** La doc LangChain avertit que
  cela permet de modifier `api_key` et `base_url` à l'exécution, donc de
  rediriger les requêtes. Sur un projet de cybersécurité, ce serait une faute.
  Liste blanche explicite uniquement.

- **Le score ne doit pas être cru sur parole.** `compute_score` renvoie un
  `detail` justificatif. Un score sans justification n'est pas présentable.

---

## Ajouter un sous-agent

1. Créer `sentinelle/agents/mon_agent.py` avec une classe héritant de `BaseAgent`.
2. Déclarer `agent_id`, `zone`, `description`, `rules`, `rule_actions`, `actions`.
3. Implémenter `sense(view, events) -> list[Signal]`.
4. Ajouter les règles correspondantes dans `config/security_config.yaml`.
5. Redémarrer le processus. Le registre découvre l'agent, l'interface l'affiche.

Aucun nœud à ajouter, aucun graphe à recompiler, aucun autre agent à modifier.

Contraintes vérifiées à l'enregistrement : chaque action doit déclarer une phase
valide. Un plugin mal formé est refusé au démarrage.

---

## Où toucher quoi

| Besoin | Fichier |
|---|---|
| un seuil, un poids, le niveau d'action d'une règle | `config/security_config.yaml` |
| un fournisseur de modèle, une chaîne de repli | `config/llm.yaml` |
| le prédicat d'une règle de détection | `sentinelle/agents/*.py` |
| une action du monde | `sentinelle/executor.py` (handler) + l'agent qui la déclare |
| la formule de score | `sentinelle/scoring.py` |
| l'ordre ou les phases du plan | `sentinelle/orchestrator/graph.py` + `PREREQUISITES` |
| l'attaque | `sentinelle/attacker.py` |
| le monde simulé | `sentinelle/world/*.py` |

---

## État actuel

**Fait et vérifié :**
- monde simulé (AD, application, poste, snapshots) — l'attaque détruit réellement
- 4 sous-agents en plugins, découverte automatique, liste blanche
- bus signé HMAC, sens unique
- exécuteur avec avant/après, post-conditions relues, ordre des phases imposé
- corrélation et score avec justification
- graphe LangGraph 18 nœuds, 3 `interrupt()` de validation humaine
- registre de snapshots en ajout seul, chaîne de hash, `choose_clean_snapshot`
- durcissement v1 → v2 dérivé de la trace, rechargement à chaud
- couche LLM à 3 backends avec repli automatique
- 29 tests verts
- 3 scripts de démonstration sans interface

**Pas fait :**
- interface Streamlit (les 5 écrans)
- bouton d'approbation dans l'interface
- comparatif A/B
- simulateur de perte à curseurs
- cas de test 10 (orchestrateur injoignable)
- cas supply chain (NetWatch Pro)

---

## Langue et style

- Tout le code, les commentaires et les messages d'interface sont **en français**.
- Pas d'accents dans le code source (encodage Windows) : écrire `severite`,
  `regle`, `executee`, `replique`. Les accents sont acceptés dans les fichiers
  `.md`.
- Les identifiants Python sont en ASCII ; les chaînes affichées peuvent contenir
  des accents si le fichier est en UTF-8.

## Git

Lecture seule uniquement : `git status`, `git diff`, `git log`. **Ne jamais
créer de commit, ni push, ni tag, ni changement de branche.** L'utilisateur
commite lui-même.
