# Sentinelle Live — une vraie application surveillée par un agent

**Deuxième cas du hackathon**, décentralisé. Le premier cas (`sentinelle-cas-principal-resilience.md`)
tourne dans un processus unique sur un monde simulé. Celui-ci fait le contraire : une
vraie application dans un conteneur, un agent dans un autre conteneur, et rien entre eux
sauf un journal.

## Le principe

```
┌──────────────────────┐         ┌──────────────────────┐
│  conteneur : app     │         │  conteneur : agent   │
│                      │         │                      │
│  l'application       │         │  l'agent             │
│  bancaire d'origine  │         │  - lit le journal    │
│  (FastAPI, SQLite)   │         │  - enquête           │
│                      │         │  - décide            │
│  + capteur           │────────▶│  - agit              │
│  (middleware,        │  journal│                      │
│   lecture seule)     │  jsonl  │  n'a JAMAIS accès    │
│                      │         │  à la base de l'app  │
│  volume : db         │         │  volume : blocked    │
│  (bank.db)           │◀────────│  (blocked_ips.json)  │
└──────────────────────┘         └──────────────────────┘
```

**L'agent ne touche pas à l'application.** Il n'a pas son code, pas sa base, pas son
système de fichiers. Son seul levier est le contenu d'un fichier de blocage, et la seule
chose qu'il observe est un journal de requêtes.

C'est ce qui rend la démonstration crédible : on ne peut pas soupçonner l'agent d'avoir
modifié l'application pour la surveiller, parce qu'il en est incapable.

### L'isolation est vérifiable

Trois volumes distincts, et un seul partagé entre l'app et l'agent :

| Volume | Monté dans | Contenu |
|---|---|---|
| `sentinelle-logs` | app, agent | `requests.jsonl`, `decisions.jsonl` |
| `sentinelle-db` | **app seulement** | `bank.db` — la base |
| `sentinelle-blocked` | app, agent | `blocked_ips.json` — le seul fichier écrit par l'agent |

On peut le vérifier en direct :

```bash
docker compose exec -T agent sh -c 'ls /app/data'
# ls: cannot access '/app/data': No such file or directory
```

La base est sur `SENTINELLE_DB_PATH` (surchargeable, voir `app/db.py`) et le fichier de
blocage sur `SENTINELLE_BLOCKED_FILE` (voir `app/security.py`). Les deux chemins sont
configurables, ce qui permet de les séparer sans toucher au code des routes.

## L'agent décide, le modèle commente

L'agent a deux têtes, et la séparation est stricte.

**Le code décide.** Les seuils sont explicites (`BRUTE_FORCE_THRESHOLD = 8`,
`ENUMERATION_THRESHOLD = 8`, `EXFILTRATION_THRESHOLD = 3`) et le verdict tombe si au
moins la moitié des mesures d'une enquête sont suspectes. C'est ce qui décide de bloquer.

**Le modèle commente.** Un LLM lit les mêmes mesures et rend un avis borné — `ALERTE`,
`RAS`, `ESCALADE` ou `INCERTAIN`. Cet avis est journalisé avec la décision, et affiché à
l'opérateur.

**Le modèle n'a aucun pouvoir.** Il ne peut pas faire bloquer une IP, ni empêcher un
blocage. Si le provider tombe, l'enquête reste valide et la décision est prise sans lui.
C'est vérifié par `tests/test_llm_non_decisionnaire.py` : un faux LLM qui répond « RAS » sur
une enquête suspecte, ou « ALERTE » sur une enquête normale, ne change rien au verdict.

### Ce que ça donne à l'écran

```
     ENQUETE brute_force sur 10.9.9.9 [high]
       [SUSPECT ] Combien d'échecs d'authentification dans la fenêtre ?
                  14 -> seuil 8 : dépassé, cadence anormale
       [SUSPECT ] Les tentatives sont-elles rapprochées dans le temps ?
                  0.6 -> une tentative par seconde ou moins : script automatisé
       [SUSPECT ] Un succès suit-il les échecs ?
                  True -> mot de passe trouvé : compromission en cours
       [SUSPECT ] L'agent utilisateur est-il un outil d'attaque ?
                  python-requests/2.31 -> outil automatisé reconnu
       VERDICT : 4 réponse(s) suspecte(s) sur 4 : alerte confirmée

       AVIS DU MODELE (minimax/MiniMax-M4, 6627 ms) :
         ESCALADE — Les 14 échecs rapprochés, l'outil automatisé et surtout
         l'authentification réussie suggèrent une compromission probable,
         exigeant une vérification urgente du compte et des journaux.
         (avis consultatif : la décision vient du code, pas du modèle)
```

### La couche de modèles

`agent/llm.py` — une interface, plusieurs backends, repli automatique. La configuration
est dans `config/llm.yaml`, les secrets dans `.env` (jamais dans l'image Docker, toujours
montés en lecture seule).

```yaml
providers:
  minimax:
    kind: openai_compatible
    base_url: https://api.minimax.io/v1
    api_key_env: MINIMAX_API_KEY   # le NOM de la variable, pas la clé
    model: MiniMax-M4
  local:
    kind: openai_compatible
    base_url_env: OLLAMA_BASE_URL
    model_env: OLLAMA_MODEL
    enabled: false
  template:
    kind: deterministic     # jamais d'appel réseau, jamais d'échec

tasks:
  opinion: [minimax, local, template]
```

Le dernier maillon est toujours `template` : un rendu déterministe qui reprend le verdict
du code. **La démo ne peut pas casser**, même provider hors service.

Pour lancer un modèle local, il suffit de passer `local.enabled: true` dans
`config/llm.yaml` et de démarrer Ollama — aucune autre modification.

### Vérifier que le modèle est branché

```bash
docker compose logs agent | head -8
#   modele minimax    MiniMax-M4             disponible
#   modele local      qwen3:8b               desactive dans la configuration
#   modele template   ?                      disponible
#   avis LLM         : actif
```

## Lancer la démo

```bash
cd sentinelle-live
docker compose up -d          # 3 conteneurs
bash demo.sh brute_force      # la démo
```

Sortie attendue :

```
  1. Remise a zero de l'etat...
     aucune IP bloquee, journaux vides

  2. AVANT : l'attaque passe
     10.9.9.9 -> 200

  3. ATTAQUE (depuis le conteneur d'attaque)
     [brute_force] 15 tentatives
     SUCCES au mot de passe n°15

  4. AGENT (attente de 2 cycles)...
     ENQUETE brute_force sur 10.9.9.9 [high]
       [SUSPECT] Combien d'échecs dans la fenêtre ?    -> 14 (seuil 8)
       [SUSPECT] Tentatives rapprochées dans le temps ? -> 0.6s
       [SUSPECT] Un succès suit-il les échecs ?        -> True
       [SUSPECT] L'agent utilisateur est-il un outil ? -> python-requests
       VERDICT : 4 réponse(s) suspecte(s) sur 4 : alerte confirmée

  5. VERIFICATION :
     IP malveillante 10.9.9.9 -> 403  (attendu 403)
     IP legitime     10.0.0.5 -> 200  (attendu 200)
     RESULTAT : OK
```

### Les quatre scénarios

```bash
bash demo.sh brute_force     # 15 tentatives de mots de passe sur /api/auth/login
bash demo.sh enumeration     # balayage de 12 routes
bash demo.sh exfiltration    # extraction du journal de sécurité par lots de 1000
bash demo.sh usurpation_ip   # démonstration de vulnérabilité (non détectable)
bash demo.sh clean           # remet l'état à zéro
```

## Les vulnérabilités réelles trouvées dans l'application

Elles ne sont pas inventées pour la démo : elles sont dans le code, et le script
`agent/attacks.py` les exploite.

### 1. Aucun anti-force brute

`/api/auth/login` accepte un nombre illimité de tentatives. Confirmé : 15 essais passent,
et le 15ᵉ trouve le vrai mot de passe. Le compte administrateur est compromis en 15
requêtes.

### 2. `X-Source-IP` falsifiable

L'application lit l'IP du client dans un en-tête HTTP :

```python
source_ip = request.headers.get("X-Source-IP", request.client.host)
```

N'importe quel client peut se faire passer pour le poste de l'administrateur (`10.0.0.5`).
Le blocage par IP — y compris celui que notre agent applique — peut être contourné.

### 3. Extraction massive du journal

`/api/admin/login-logs?limit=1000` renvoie mille entrées d'un coup, sans limitation de
débit. Trois appels suffisent à aspirer 3000 lignes du journal de sécurité.

### 4. Pas de révocation de session

Les sessions durent deux heures. Un token volé reste valable, même après un changement
de mot de passe.

## Pourquoi `usurpation_ip` n'est pas détectable

Cette attaque fait **une seule requête**. Il n'y a aucun motif à corréler : une requête
isolée est indiscernable d'un accès légitime. Le script affiche volontairement
`NON DETECTABLE` plutôt que d pretended le contraire.

C'est la bonne réponse face à un jury qui en demande plus : l'agent ne détecte pas ce qui
n'existe pas dans les données. La parade réelle est architecturale (ne pas se fier à un
en-tête pour l'identité réseau), pas heuristique.

## Ce que l'agent décide, et comment

L'agent ne « bloque pas parce que ça ressemble à une attaque ». Il pose des questions, y
répond avec des faits mesurés, et le verdict tombe par une règle explicite.

**Les seuils** (`agent/sentinel_agent.py`) :

| Seuil | Valeur | Justification |
|---|---|---|
| `BRUTE_FORCE_THRESHOLD` | 8 échecs 401 | sous 8, c'est une faute de frappe |
| `ENUMERATION_THRESHOLD` | 8 routes distinctes | 12 routes en 403 ; seuil 8 = bien au-dessus du bruit de fond |
| `EXFILTRATION_THRESHOLD` | 3 lectures du journal | 3 × 1000 entrées |

**Le verdict** : une enquête est confirmée si au moins la moitié de ses réponses sont
suspectes (`conclude()`, ligne 105 de `sentinel_agent.py`).

**L'action** : l'agent écrit l'IP dans `data/blocked_ips.json`, que l'application relit à
chaque requête. L'effet est immédiat et réel — vérifié par une requête de contrôle après
la décision.

## Les bugs trouvés en fiabilisant la démonstration

C'est la partie la plus honnête du document. Chaque bug ci-dessous a fait échouer une
démonstration avant d'être corrigé.

**Un seuil inatteignable rendait l'énumération indétectable.** `ENUMERATION_THRESHOLD`
valait 20, mais l'attaque ne produit que 14 refus. L'enquête s'ouvrait, le verdict
disait « rien d'anormal », et rien n'était bloqué. Le seuil est maintenant aligné sur les
valeurs réelles des attaques.

**Un agent utilisateur non reconnu.** L'énumération utilise `Python-urllib/3.11`, qui ne
figurai pas dans la liste des outils d'attaque (qui ne contenait que `python-requests`).
Corrigé.

**Un offset périmé rendait l'agent aveugle.** Après une troncature du journal entre deux
démonstrations, l'agent mémorisait un offset au-delà de la fin du fichier et ne relisait
jamais rien — sans erreur, sans trace. Trois protections maintenant : empreinte des 256
premiers octets, comparaison de taille, et relecture forcée si le journal grossit sans
que rien soit lu.

**Un garde anti-boucle inopérant.** L'agent refusait de re-bloquer une IP pendant 30 s
après une décision. Après une remise à zéro, la liste était vide mais l'agent s'en
souvenait : il enquêtait sans jamais bloquer. Remplacé par la vraie condition — ne pas
re-bloquer ce qui est déjà bloqué.

**L'ordre des opérations dans le script comptait.** Vider la liste de blocage puis tronquer
le journal immédiatement laisse l'agent lire un fichier en cours de troncature. Le script
laisse maintenant un cycle entre les deux.

**L'isolation était affirmée, pas garantie.** Le premier montage partageait un seul volume
`data` entre l'app et l'agent : l'agent voyait donc `bank.db`. La documentation affirmait
« l'agent n'a pas accès à la base » — c'était faux. Corrigé : la base est sur un volume
monté uniquement dans le conteneur `app`, et seul `blocked_ips.json` est partagé. Vérifié :
`ls /app/data` échoue depuis le conteneur agent.

**L'agent bloquait la passerelle Docker.** `172.18.0.1` est l'adresse par laquelle l'hôte
atteint les conteneurs. Un test qui provoquait des logins ratés depuis l'hôte a fait
bloquer cette adresse, cassant tout accès légitime. Le réseau Docker (172.16/12) est
maintenant protégé.

**L'authentification est par Bearer token, pas par cookie.** Le premier test de
transparence envoyait un cookie et obtenait 401 partout. Le capteur n'y était pour rien :
c'est le test qui était faux.

## Vérification

**Test de transparence du capteur** (`tests/test_capteur_transparent.py`) : 11 routes,
statuts inchangés — le capteur ne modifie le comportement de l'application.

```bash
python tests/test_capteur_transparent.py
# OK : le capteur ne modifie le comportement de aucune route
```

**Campagnes de bout en bout** : 9 exécutions consécutives (3 scénarios × 3) et 18 exécutions
mélangées en ordre variable, sur Docker.

## Limites connues

- **Le LLM est un avis, pas un décideur.** C'est un choix assumé : le jury peut lire les
  règles du code et vérifier qu'aucun avis ne change une décision. Mais un modèle qui
  proposerait un plan d'action adaptatif serait plus riche — et plus risqué.
- **La chaîne de raisonnement affichée est celle du code**, pas celle du modèle. Les
  mesures et les seuils sont en clair ; le modèle commente, il ne réécrit pas
  l'explication. C'est plus honnête, mais moins « vivant » qu'une narration générée.
- **Le capteur est dans le même conteneur que l'application.** Il est en lecture seule
  (aucune route modifiée — prouvé par le test de transparence), mais un conteneur séparé
  pour le capteur serait plus rigoureux.
- **La fenêtre de 60 secondes** est un choix. Des attaques plus lentes passeraient
  sous le radar.
- **`usurpation_ip` reste indétectable** — voir plus haut.
- **Le fichier de blocage est un canal d'écriture de l'agent vers l'app.** L'app le relit
  à chaque requête : c'est une interface réelle, mais un canal plus formel (une API
  d'administration) serait plus propre.
- **Le modèle est appelé en synchrone**, ce qui bloque le cycle pendant 5 à 9 secondes.
  Pour une démo c'est acceptable ; en production il faudrait une file d'attente.
