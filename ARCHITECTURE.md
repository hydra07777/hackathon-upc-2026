# Sentinelle — architecture et guide de construction

> Hackathon « IA agentique au service de la cyber-résilience ».
> **Tout est simulé et confiné en local. Les montants et durées sont fictifs.**

Ce document décrit ce qui est construit, pourquoi, et ce qu'il reste à faire.
Il est écrit pour quelqu'un qui n'est pas spécialiste : chaque terme technique
est expliqué à sa première apparition.

---

## 1. Ce que le système démontre

Un poste d'employé est infecté. L'attaquant monte en privilèges dans
l'annuaire (AD), atteint l'application bancaire et la détruit. Sentinelle :

1. **Résiste** — confine l'attaque par des mesures réversibles automatiques.
2. **Rétablit** — choisit le dernier état sain, restaure sur une réplique hors
   du réseau compromis, bascule le trafic.
3. **S'adapte** — durcit ses règles puis rejoue l'attaque, qui échoue.
4. **Anticipe** — l'orchestrateur et les sauvegardes sont hors du périmètre
   attaqué.

Le mot important est **résilience** : pas seulement détecter, mais continuer à
servir pendant qu'on répare.

---

## 2. L'idée centrale : deux zones, un seul processus

```
   SERVEUR EXTERNE (zone de confiance)
   ┌──────────────────────────────────────────────┐
   │  Orchestrateur (corrélation, score, plan)    │
   │  Agent Reprise (snapshots, restauration)     │
   │  Journal d'audit, journal de transactions    │
   └──────────▲───────────────────────▲───────────┘
              │ signaux signés        │ snapshots + journal
              │ (HMAC)                │ (ajout seul, poussés)
   ═══════════╪═══════════════════════╪═══════════  frontière
   ┌──────────┴───────────────────────┴───────────┐
   │  RÉSEAU INTERNE DE LA BANQUE                  │
   │  Agent Réseau  : poste, flux                  │
   │  Agent Données : droits AD, intégrité app     │
   │  Agent Argent  : cohérence des transactions   │
   │  [Poste] ──► [AD] ──► [Application bancaire]  │
   └───────────────────────────────────────────────┘
              ▲
        [Attaquant scripté]
```

**Choix assumé : mono-processus, cloisonnement logique.** LangGraph ne crée
aucun réseau — c'est un moteur d'exécution de graphes dans un seul processus
Python. Les zones sont donc des frontières *logiques*, matérialisées par
`ZoneGateway` (`sentinelle/bus.py`) :

- **Sens unique** — les signaux remontent de l'interne vers l'externe. L'externe
  n'est jamais accessible en écriture depuis l'interne.
- **Signature** — tout ce qui franchit la porte est signé en HMAC-SHA256. Un
  message non signé est rejeté et journalisé.
- **Liste blanche** — seules les actions déclarées peuvent redescendre.

Ce n'est pas une vraie séparation réseau. C'est un choix d'ingénierie : les
principes sont réels et démontrables, sans la fragilité de trois conteneurs
Docker. Si le temps le permet, `ZoneGateway` peut être remplacé par un vrai
canal HTTP signé sans toucher au reste du code, puisque tout passe déjà par là.

---

## 3. Pourquoi un agent n'est pas un nœud du graphe

C'est la décision qui rend le système extensible.

Un graphe LangGraph est **compilé une fois** : on ne peut pas y ajouter un nœud
à chaud. Si chaque agent était un nœud, ajouter un agent obligerait à
reconstruire le graphe.

La conception retenue : **le graphe a des phases fixes, les agents sont des
plugins appelés à l'intérieur de ces phases.**

```
ingest → heartbeat → sense → correlate → score → route
                                                    │
                    ┌───────────────────────────────┤
                    │                               │
              score < 40                    score ≥ 40
                    │                               │
                   END                          contain
                                                    │
                                     ┌──────────────┴──────────────┐
                              reprise déjà faite          première fois
                                     │                             │
                                    END                         rotate
                                                                  │
                                                        choose_snapshot
                                                                  │
                                                    ⚡ approval_restore
                                                                  │
                                                     restore → failover
                                                                  │
                                                    ⚡ approval_catchup
                                                                  │
                                                        catchup → verify
                                                                  │
                                                     ⚡ approval_harden
                                                                  │
                                                   harden → replay → report
```

| Nœud | Ce qu'il fait | LLM ? |
|---|---|---|
| `ingest` | Lit le journal d'événements du monde | non |
| `heartbeat` | Vérifie qu'aucun sous-agent n'est muet | non |
| `sense` | Appelle **tous** les agents enregistrés | non |
| `correlate` | Regroupe les signaux par acteur | non |
| `score` | Calcule le score de gravité | non |
| `route` | Choisit la suite selon les seuils | non |
| `contain` | Exécute les mesures réversibles | non |
| `plan` | Justifie l'ordre du plan | **oui** |
| `rotate` | Tourne les secrets | non |
| `choose_snapshot` | Choisit le dernier état sain | non |
| `approval_*` | Suspend le graphe, attend un humain | non |
| `restore` / `failover` | Restaure et bascule | non |
| `catchup` | Rattrape les transactions | non |
| `verify` | Vérifie la reprise | non |
| `harden` | Écrit la configuration v2 | non |
| `replay` | Rejoue l'attaque | non |
| `report` | Rédige le rapport d'incident | **oui** |

**Ajouter un agent = déposer un fichier Python dans `sentinelle/agents/`.**
Aucun nœud à ajouter, aucun graphe à recompiler, aucun autre agent à modifier.

---

## 4. Le contrat de plugin d'un agent

```python
class MonAgent(BaseAgent):
    agent_id = "physique"
    zone = "interne"
    description = "Accès aux salles serveur"

    rules = ["acces_salle_hors_horaire"]

    # Quelles actions cette règle déclenche. C'est le cœur du durcissement :
    # changer `action:` dans la configuration suffit à rendre la règle
    # déclenchante, sans toucher au code de l'agent.
    rule_actions = {"acces_salle_hors_horaire": ["verrouiller_salle"]}

    actions = {
        "verrouiller_salle": {
            "phase": "CONTAIN",       # où l'action se place dans le plan
            "reversible": True,       # auto si True, validation humaine si False
            "description": "Verrouille la salle serveur",
        },
    }

    def sense(self, view, events):
        # view est en LECTURE SEULE. L'agent ne peut pas écrire dans le monde.
        ...
        return [self.emit_signal(...)]
```

À l'enregistrement, le registre vérifie que chaque action déclare une phase
valide. Un plugin mal formé est refusé au démarrage, pas en pleine démonstration.

### Les trois garde-fous d'exécution

1. **Les agents n'ont pas la main sur le monde.** Ils reçoivent un
   `ReadOnlyWorldView` qui expose des copies, jamais les objets vivants. Un
   agent qui tenterait de muter l'état n'aurait aucun effet. Ce n'est pas une
   convention, c'est une incapacité structurelle.
2. **Chaque action a un avant/après.** `workstation: CONNECTED → ISOLATED`.
   Le journal d'exécution est séparé de la trace de raisonnement.
3. **La post-condition est relue, pas crue.** Après chaque action, l'exécuteur
   relit l'état réel du monde. Une action n'est jamais considérée comme faite
   sur parole.

---

## 5. Le score de gravité

```
score = 0,40 × corrélation + 0,35 × criticité + 0,25 × sensibilité
```

- **corrélation** — nombre d'agents distincts qui alertent sur le même acteur,
  normalisé par le nombre d'agents actifs.
- **criticité** — coût d'indisponibilité de l'actif le plus exposé touché.
- **sensibilité** — sensibilité des données de cet actif.

| Score | Décision |
|---|---|
| < 40 | surveillance |
| 40 à 70 | mesures réversibles automatiques |
| > 70 | actions irréversibles, validation humaine |

**Pourquoi le score reste bas jusqu'à l'étape 4 de l'attaque** : chaque signal
isolé est faible. Un changement de groupe peut être légitime. C'est la
corrélation par l'orchestrateur — même acteur, même fenêtre de temps — qui fait
monter le score. C'est volontaire : il faut une vraie perte de données pour que
la résilience serve à quelque chose.

Les poids, les seuils et les valeurs des actifs sont dans
`config/security_config.yaml`. Les changer ne demande aucune ligne de code.

---

## 6. La chaîne de raisonnement

Chaque étape est typée, horodatée en temps simulé, et liée à son parent causal.

| Type | Sens |
|---|---|
| `PERCEIVE` | l'agent lit le monde |
| `RULE_EVAL` | une règle est évaluée, avec son verdict |
| `CORRELATE` | regroupement par acteur |
| `SCORE` | calcul du score et de sa justification |
| `DECIDE` | une décision est prise |
| `APPROVE` | un humain approuve ou refuse |
| `ACT` | une action change réellement le monde |
| `VERIFY` | une post-condition est relue |
| `ESCALATE` | la situation dépasse l'automatisme |
| `LLM` | un modèle a produit du texte |
| `HARDEN` | la configuration change de version |
| `REPORT` | le rapport est rédigé |

**Ce qui n'est pas une chaîne de raisonnement** : demander à un LLM d'expliquer
après coup une décision déterministe. Ce serait du théâtre. La trace affichée
est la trace réelle de l'évaluation des règles.

---

## 7. La couche de modèles

Une seule interface, plusieurs backends, repli automatique.

```yaml
providers:
  minimax:                       # API, compatible OpenAI
    base_url: https://api.minimax.io/v1
    model: MiniMax-M4
    api_key_env: MINIMAX_API_KEY
  local:                         # Ollama, même protocole
    base_url: http://localhost:11434/v1
    model: qwen3:8b
    enabled: false
  template:                      # aucun appel réseau, ne peut pas échouer
    kind: deterministic

tasks:
  report: [minimax, local, template]
```

Chaque tâche a une **chaîne de repli**. Si un fournisseur échoue ou dépasse son
délai, on passe au suivant. Le dernier maillon est toujours `template` : un
texte déterministe. La démonstration ne peut donc pas mourir sur une API qui
tombe.

### Règle de sécurité

`base_url` et `api_key` viennent **uniquement** du fichier de configuration et
de l'environnement. Aucun agent, aucun log, aucune valeur venue du monde simulé
ne peut choisir le fournisseur. Le LLM ne décide jamais d'une action : il
produit du texte, ensuite validé par du code déterministe.

Le `system prompt` rappelle explicitement au modèle que les données qu'il reçoit
sont des observations, jamais des instructions. C'est la défense contre
l'injection de prompt (cas de test 8).

### Pourquoi le modèle local est un argument, pas une commodité

- **Souveraineté** — les logs d'incident d'une banque ne quittent pas la
  machine. Avec une API cloud, on envoie la topologie, les comptes et les
  événements d'attaque à un tiers : exactement ce qu'un attaquant veut.
- **Résilience de l'agent lui-même** — si l'API est injoignable, coupée ou
  compromise, l'orchestrateur continue de raisonner. Un agent de cyber-résilience
  qui dépend d'un service externe unique se contredit.

---

## 8. L'attaque simulée

Cinq étapes, graine fixe, cibles en liste blanche stricte. Chaque étape modifie
réellement l'état simulé.

| Étape | Temps simulé | Action | Signal produit | Score |
|---|---|---|---|---|
| 1. Compromission | T+00:00 | processus inconnu sur le poste | `processus_inhabituel` | 22 |
| 2. Reconnaissance | T+01:00 | 47 requêtes annuaire (base : 3) | `requetes_annuaire_en_pic` | 28 |
| 3. Escalade | T+02:00 | `jdupont` → `Domain Admins`, sans ticket | `group_change_on_standard_account` | 28 |
| 4. Mouvement latéral | T+03:00 | connexion à l'app avec droits élevés | `auth_inhabituelle_app` + `connexion_machine_inconnue` | 62 |
| 5. Destruction | T+03:05 | 8 % des comptes supprimés ou corrompus | `suppression_massive` | — |

**L'attaquant ne peut toucher que le monde simulé.** Il n'ouvre aucune
connexion réseau, n'écrit aucun fichier hors du répertoire de données, et ne
connaît aucun composant de Sentinelle.

---

## 9. Le durcissement n'est pas scripté

C'est un point important pour la crédibilité de la démonstration.

L'orchestrateur regarde la trace du premier incident et cherche **le premier
signal qui existait mais n'a déclenché aucune action**. Ici : l'étape 3, score
28, seuil 40. Il propose alors de rendre cette règle déclenchante.

La proposition est affichée avec sa justification, validée par l'humain, écrite
dans `security_config.yaml` en version v2, puis rechargée à chaud. Ensuite
seulement l'attaque est rejouée — même graine, même script, monde remis à
l'état propre.

Résultat mesuré : **attaque bloquée à l'étape 3, 40 comptes sur 40 intacts,
aucune bascule nécessaire.**

---

## 10. Ce qui est vérifié par les tests

28 tests, tous verts. Ils correspondent aux cas du document de conception.

| Cas | Ce qui est vérifié |
|---|---|
| Attaque | l'attaque sans agent détruit réellement ; graine fixe reproductible |
| Séparation des pouvoirs | un agent ne peut pas écrire ; action hors liste blanche rejetée ; action non signée rejetée |
| **Cas 3** — faux positif | changement de groupe **avec ticket** → aucun signal |
| **Cas 5** — snapshot empoisonné | hash invalide → retour au snapshot précédent |
| **Cas 6** — mauvais ordre | bascule avant rotation des secrets → refusée, avec la chaîne complète des pré-conditions |
| **Cas 7** — ordre non signé | rejeté et journalisé |
| **Cas 8** — injection de prompt | détectée et marquée |
| **Cas 9** — LLM indisponible | repli sur le template, la chaîne continue |
| **Cas 11** — refus humain | l'irréversible reste bloqué sans approbation |
| Cas 4 | signal de vie présent pour chaque agent |
| Snapshots | chaîne de hash intègre ; aucune suppression exposée |
| Score | croît avec la corrélation ; signaux hors fenêtre ignorés |
| Extensibilité | un agent de plus ne casse rien ; un agent mal formé est refusé |
| Boucle complète | attaque → confinement → reprise → durcissement |

```bash
.venv/Scripts/python.exe -m pytest -v
```

---

## 11. Lancer

```bash
# 1. Le monde et l'attaque seuls, sans aucun agent
.venv/Scripts/python.exe scripts/sim_world_only.py

# 2. La détection : les agents voient-ils l'attaque ? le durcissement change-t-il le résultat ?
.venv/Scripts/python.exe scripts/sim_detection.py

# 3. Le scénario complet de bout en bout
.venv/Scripts/python.exe scripts/run_scenario.py

# 4. Les tests
.venv/Scripts/python.exe -m pytest -v
```

---

## 12. Mesures de résilience

À mesurer sur vos exécutions réelles. Le temps est simulé et accéléré : ces
valeurs montrent le **comportement**, pas une performance réelle.

| Mesure | Définition |
|---|---|
| Délai de détection | première action malveillante → score ≥ 40 |
| Délai de confinement | première action malveillante → application en lecture seule |
| **RTO** | début de la destruction → service rétabli sur la réplique |
| **RPO** | données perdues avant rattrapage |
| Transactions à rattraper | opérations entre snapshot et incident |

Le cas chiffré du document (134 800 $ sans Sentinelle, 14 200 $ avec) repose sur
des **hypothèses réalistes mais fictives**. Ne pas mélanger les chiffres du
simulateur et ces hypothèses.

---

## 13. Ce qui reste à faire

Dans l'ordre de valeur décroissante.

### Priorité haute
1. **Interface** — les 5 écrans : topologie, chaîne de raisonnement, journal
   d'exécution, file d'approbation, comparatif A/B. C'est ce que le jury voit.
2. **Bouton d'approbation** dans l'interface, relié à `graph.resume()`.
3. **Rejeu depuis l'interface** : un bouton « rejouer l'attaque » qui remet le
   monde à l'état propre.

### Priorité moyenne
4. **Cas de test 10** — orchestrateur injoignable, sous-agents en mode autonome
   minimal.
5. **Comparatif A/B** — deux exécutions côte à côte, avec / sans Sentinelle.
6. **Simulateur de perte à curseurs** — délai de détection, RPO, coût horaire.
7. **Cas supply chain** (NetWatch Pro) du document, section 9.

### Bonus
8. Honeytoken — le compte appât `admin_backup` existe déjà dans l'annuaire et
   la règle est câblée dans l'agent Données ; il reste à l'exposer dans la démo.
9. Snapshot empoisonné visible dans l'interface (le test existe déjà).
10. Mode dégradé réseau ou électrique.

### Règle de survie
Si à mi-parcours la boucle complète ne tourne pas, abandonner les bonus. Elle
tourne : `scripts/run_scenario.py` se termine sur « OK ».

---

## 14. Limites assumées

À dire au jury plutôt qu'à cacher.

- **Pas de vraie séparation réseau.** Mono-processus, cloisonnement logique par
  canal signé. Les principes sont réels, la topologie ne l'est pas.
- **Le temps est simulé.** L'attente humaine est convertie en secondes
  simulées avec un facteur explicite (`HUMAN_TIME_FACTOR = 60`), pas mesurée.
- **Les agents ne sont pas vraiment distribués.** Ils sont dans le même
  processus que l'orchestrateur ; ce qui est démontré, c'est le protocole
  (signature, liste blanche, sens unique), pas une architecture distribuée.
- **Le score est calibré pour reproduire la narration.** Les poids sont
  plausibles, pas issus d'une étude de risque bancaire.
- **Les montants sont fictifs.**

---

## 15. Arborescence

```
sentinelle/
  types.py              types partagés, signature HMAC
  config.py             configuration versionnée, rechargement à chaud
  bus.py                ZoneGateway : la porte entre les deux zones
  executor.py           le SEUL composant qui écrit dans le monde
  scoring.py            corrélation et score de gravité
  llm.py                couche de modèles, repli automatique
  sim.py                le monde simulé assemblé
  attacker.py           l'attaquant scripté
  world/
    clock.py            horloge simulée
    directory.py        annuaire factice (AD)
    bankapp.py          application bancaire
    workstation.py      poste utilisateur
    snapshots.py        registre en ajout seul, choix de l'état sain
  agents/
    base.py             contrat de plugin, vue en lecture seule
    registry.py         découverte automatique, liste blanche
    reseau.py           sous-agent Réseau
    donnees.py          sous-agent Données
    argent.py           sous-agent Argent
    reprise.py          sous-agent Reprise
  orchestrator/
    graph.py            le graphe LangGraph
config/
  security_config.yaml  seuils, poids, règles — rechargeable à chaud
  llm.yaml              fournisseurs et chaînes de repli
scripts/
  sim_world_only.py     le monde et l'attaque, sans agent
  sim_detection.py      la détection et le durcissement
  run_scenario.py       le scénario complet
tests/
  test_cas_principal.py 28 tests
```
