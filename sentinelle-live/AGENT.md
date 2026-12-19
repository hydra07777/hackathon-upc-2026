# AGENT.md — contexte du projet Sentinelle Live

## Ce qu'est ce projet

Second cas du hackathon « IA agentique au service de la cyber-résilience ».
**Décentralisé** : à l'inverse du premier cas (`../sentinelle-cas-principal-resilience.md`,
un processus unique sur un monde simulé), ici on supervise une **vraie application** dans
un conteneur Docker, avec un **agent dans un autre conteneur**.

L'application est une application bancaire FastAPI + SQLite, clonée depuis
`https://github.com/baki0071/hackathon-mvp.git`. Elle est utilisée telle quelle : aucune
route n'est modifiée.

## Les trois conteneurs

| Conteneur | Image | Rôle |
|---|---|---|
| `sentinelle-app` | `Dockerfile.app` | l'application + le capteur de requêtes |
| `sentinelle-agent` | `Dockerfile.agent` | l'agent : lit, enquête, décide, agit |
| `sentinelle-attack` | `Dockerfile.app` | lance les attaques (scripts montés en lecture seule) |

Le partage passe par des volumes Docker :

| Volume | `app` | `agent` | Contenu |
|---|---|---|---|
| `sentinelle-logs` | oui | oui | `requests.jsonl`, `decisions.jsonl` |
| `sentinelle-db` | oui | **non** | `bank.db` — la base |
| `sentinelle-blocked` | oui | oui | `blocked_ips.json` |

## Règle d'architecture à ne pas casser

**L'agent n'a JAMAIS accès au code ni à la base de l'application.**

- L'image `Dockerfile.agent` ne contient que `agent/`.
- La base est sur un volume monté **uniquement** dans le conteneur `app`.
- L'agent n'a que `blocked_ips.json`, sur un volume séparé.

C'est ce qui rend la démo crédible. Si on donnait à l'agent la base de l'app, la question
« comment savez-vous qu'il ne triche pas ? » n'aurait pas de réponse.

**Vérification :**

```bash
docker compose exec -T agent sh -c 'ls /app/data'
# ls: cannot access '/app/data': No such file or directory
```

Les deux chemins sont configurables par variables d'environnement, ce qui permet de les
séparer sans toucher au code des routes :

- `SENTINELLE_DB_PATH` → base (`app/db.py`)
- `SENTINELLE_BLOCKED_FILE` → liste de blocage (`app/security.py` et l'agent)

## Le capteur

`app/sensor.py` est un middleware FastAPI. Il est **en lecture seule** : il journalise,
il ne bloque rien, ne modifie aucune route, ne change aucun statut HTTP.

`serve_watched.py` construit l'instance FastAPI et ajoute le middleware. On n'importe
jamais `app.main` directement.

Point important : le capteur a été écrit dans `app/sensor.py` (plutôt qu'à côté) pour
respecter la convention du projet d'origine, mais `Dockerfile.agent` n'en copie pas.

## L'agent

`agent/sentinel_agent.py` — une classe `Sentinel` qui tourne en boucle :

1. `poll()` — lit les nouvelles lignes du journal
2. `investigate()` — ouvre une enquête par IP si un seuil est franchi
3. `block()` — écrit l'IP dans `data/blocked_ips.json`

**L'enquête** pose des questions factuelles (combien d'échecs ? quel user-agent ? un
succès suit-il ?) et le verdict tombe si **au moins la moitié** des réponses sont
suspectes (`Investigation.conclude()`).

**Les seuils** sont en tête de fichier et justifiés en commentaire :
`BRUTE_FORCE_THRESHOLD = 8`, `ENUMERATION_THRESHOLD = 8`, `EXFILTRATION_THRESHOLD = 3`.

## La couche LLM

`agent/llm.py` — gateway réutilisé du projet principal, adapté pour un agent exécuté
comme script (pas comme package : l'import `from .types import` est devenu
`from llm_types import`, le nom `types`entrant en conflit avec le module standard
de Python).

`agent/llm_opinion.py` — avis consultatif borné. Le modèle rend `ALERTE` / `RAS` /
`ESCALADE` / `INCERTAIN`, avec sa justification.

**Règle : le modèle ne décide RIEN.** L'action de blocker dépend uniquement du verdict
du code (`inv.suspicious`). L'avis est journalisé avec la décision et affiché.

### Configuration

- `config/llm.yaml` — providers et chaînes de repli. Monté en lecture seule dans le
  conteneur.
- `.env` — les secrets (`MINIMAX_API_KEY`). Monté en lecture seule, **jamais dans
  l'image Docker**.

`api_key_env` attend le NOM d'une variable d'environnement, jamais la clé.

### Chemins

Le chemin de la config ne peut pas être `parent.parent` : dans le conteneur, l'agent est
dans `/agent` et la config dans `/app`, donc `parent.parent` donnerait `/`. `_find_root()`
cherche le répertoire qui contient `config/llm.yaml`.

### Repli

La chaîne finit toujours par `template` : un rendu déterministe qui reprend le verdict du
code. Si le provider tombe, l'enquête reste valide, l'avis devient `incertain`.

Pour activer un modèle local : `local.enabled: true` dans `config/llm.yaml` + Ollama qui
tourne. Aucune autre modification.

### Test

```bash
python tests/test_llm_non_decisionnaire.py
```

Vérifie qu'un avis « ras » sur une enquête suspecte, ou « alerte » sur une enquête
normale, ne change rien au verdict du code.

## Les commandes

```bash
docker compose up -d                # démarrer
bash demo.sh brute_force            # la démo
bash demo.sh enumeration            # autre scénario
bash demo.sh clean                  # état neuf
docker compose logs agent --tail 20 # voir l'agent
docker compose down                 # arrêter

# Vérifier que l'agent n'a pas accès à la base
docker compose exec -T agent sh -c 'ls /app/data'   # doit échouer

# Vérifier que le capteur ne change rien au comportement de l'app
python tests/test_capteur_transparent.py

# Vérifier que le LLM ne decide de rien
python tests/test_llm_non_decisionnaire.py
```

## Pièges déjà payés

**Les seuils doivent être calibrés sur les valeurs RÉELLES des attaques.** Un seuil à 20
quand l'attaque n'en produit que 14 rend la détection impossible sans erreur visible.

**Le journal peut être tronqué entre deux démonstrations.** L'agent a trois protections
(empreinte de tête, taille, relecture forcée au silence). Ne pas les simplifier sans
refaire la campagne de 15 exécutions.

**Un garde anti-boucle temporel est un piège.** Il rendait l'agent inopérant après une
remise à zéro : il se souvenait d'une décision récente et refusait de re-bloquer une IP
qui ne l'était plus. La seule condition nécessaire est « ne pas re-bloquer ce qui est
déjà bloqué ».

**L'ordre des opérations du script compte.** Vider la liste de blocage, laisser un cycle,
puis tronquer le journal. Dans l'autre sens l'agent lit un fichier en cours de troncature.

**Sous Windows, `$PWD` est un chemin MSYS** que Python interprète mal : l'agent écrivait
dans `\c\Users\...` pendant que l'app lisait `C:\Users\...`. Dans Docker le problème
disparaît. En local, passer un chemin natif.

## Ce qui n'est pas fait

- **Le LLM ne propose pas de plan d'action adaptatif.** Il commente les mesures, il ne
  décide pas. Un modèle qui proposerait un plan serait plus riche, et plus risqué.
- Le capteur partage le conteneur de l'app (lecture seule, mais un conteneur séparé
  serait plus rigoureux).
- `usurpation_ip` est volontairement **non détectable** : une requête isolée n'a pas de
  motif à corréler. Ne pas prétendre le contraire.
- L'appel au modèle est synchrone : il bloque le cycle pendant 5 à 9 secondes.
