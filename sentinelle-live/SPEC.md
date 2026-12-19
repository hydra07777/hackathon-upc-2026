# SPEC.md : Projet Sentinelle, partie Bakila (Application bancaire)

> Environnement de **simulation** : données fictives uniquement, aucune connexion à un vrai système, tout en local.

## 1. Rôle de ce bloc dans le projet

Le scénario du hackathon : un malware simulé s'exécute sur le poste d'un agent physique, teste s'il peut se connecter en **admin** à l'application bancaire, puis simule un ransomware. L'Agent Rx (Paysayo) surveille, l'Agent de Reprise (Mubwaka) restaure, l'orchestrateur (Musulumbila) relaie à la supervision humaine.

Ce bloc fournit la **cible** de tout ce scénario. Il doit donc être :
- fonctionnel même simplifié,
- **observable** (journaux clairs, état de santé, intégrité vérifiable),
- **restaurable** (état sain de référence).

## 2. Hors périmètre

Pas d'USSD, pas de Docker, pas de paiements réels, pas de vraies données, pas de framework front (React, etc.).

## 3. Stack imposée

| Élément | Choix |
|---|---|
| Langage / API | Python 3.11+, FastAPI, Uvicorn |
| Base de données | SQLite (fichier unique `data/bank.db`), module `sqlite3` standard |
| Front | HTML + CSS + JavaScript pur, servi par FastAPI depuis `static/` |
| Mots de passe | `hashlib.pbkdf2_hmac` (bibliothèque standard) |
| Dépendances | `fastapi`, `uvicorn` uniquement (fichier `requirements.txt`) |
| Lancement | `python start.py` (un seul script) |

## 4. Structure du dépôt

```
bank-app/
  start.py                  # lance l'application (uvicorn)
  requirements.txt
  README.md
  app/
    main.py                 # création de l'app FastAPI, montage des routes et de static/
    db.py                   # connexion SQLite, helpers
    models.py               # schémas Pydantic
    routes_bank.py          # clients, comptes, transactions
    routes_health.py        # /health, /integrity
    routes_auth.py          # (jalon 3) connexion
    routes_admin.py         # (jalon 3) panneau admin
    security.py             # (jalon 3) hash, sessions, droits
    logging_json.py         # journaux JSON lignes
  scripts/
    init_db.py              # (jalon 2) recrée la base et les données fictives
    make_reference.py       # (jalon 2) copie saine + empreinte SHA-256
  static/
    index.html  clients.html  account.html  admin.html (jalon 3)
    css/style.css
    js/app.js
  data/
    bank.db                 # base en service (non versionnée)
  reference/                # copie saine, stockée à part
    bank.db.ref
    bank.db.sha256
  logs/
    auth.log.jsonl          # (jalon 3)
  tests/
```

## 5. Conventions

- Toutes les routes d'API sont préfixées par `/api`, sauf `/health` et `/integrity`.
- Réponses JSON, erreurs au format `{"error": "message", "code": "CODE_COURT"}` avec le bon statut HTTP.
- Montants en **entiers** (centimes) pour éviter les erreurs d'arrondi. Devise unique : `USD`.
- Horodatages en ISO 8601 UTC.
- Requêtes SQL **paramétrées** uniquement (jamais de concaténation de chaînes).
- Code commenté en français, noms de variables et de fonctions en anglais.
- Aucun secret réel dans le code. Les identifiants de démo sont documentés ici et dans le README.

## 6. Jalon 1 : L'application bancaire (fonctionnelle, même simplifiée)

### 6.1 Données minimales (tables créées au démarrage si absentes)

- `clients(id, first_name, last_name, phone, created_at)`
- `accounts(id, client_id, account_number, balance_cents, currency, status)`
- `transactions(id, account_id, type, amount_cents, counterparty_account_id, created_at, status)`

`type` ∈ `deposit`, `withdrawal`, `transfer`.

Données de départ : 8 à 10 clients fictifs, 1 ou 2 comptes chacun, quelques transactions passées.

### 6.2 Endpoints

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/health` | `{ "status": "ok", "app_version": "1.0.0", "timestamp": "..." }` |
| GET | `/api/clients` | Liste des clients |
| GET | `/api/clients/{id}` | Détail d'un client et ses comptes |
| GET | `/api/accounts/{id}` | Détail et solde d'un compte |
| GET | `/api/accounts/{id}/transactions` | Historique d'un compte |
| POST | `/api/transactions` | Crée une transaction |

`POST /api/transactions` : corps `{ "account_id": 1, "type": "deposit|withdrawal|transfer", "amount_cents": 5000, "to_account_id": 2 }` (`to_account_id` obligatoire pour `transfer`).

Règles : montant > 0, retrait et virement refusés si solde insuffisant, compte inexistant ou inactif refusé, opération **atomique** (une seule transaction SQL).

### 6.3 Pages front

- `index.html` : tableau de bord avec le **bandeau d'état de l'application** (vert « Opérationnelle » / rouge « Indisponible »), alimenté par `/health` toutes les 3 secondes.
- `clients.html` : liste des clients, lien vers leurs comptes.
- `account.html` : solde, historique, formulaire de nouvelle transaction.

Le bandeau doit passer au rouge si `/health` ne répond pas ou répond autre chose que `ok`. Transition CSS douce.

### 6.4 Critères de réussite (à tester à la main)

1. `python start.py` lance l'application sans erreur.
2. La page d'accueil s'affiche, bandeau vert.
3. On effectue un dépôt, un retrait et un virement : les soldes changent correctement.
4. Un retrait supérieur au solde est refusé avec un message clair.
5. On arrête le serveur : le bandeau passe au rouge côté navigateur.

## 7. Jalon 2 : La base de données associée

### 7.1 Schéma complet

Ajouts au schéma du jalon 1 :
- `users(id, username, password_hash, salt, role, display_name, active)` avec `role` ∈ `agent_physique`, `admin`
- `login_logs(id, timestamp, username, source_ip, success, reason)`
- `sessions(token, user_id, created_at, expires_at)`

### 7.2 Scripts

- `scripts/init_db.py` : supprime et recrée `data/bank.db`, crée toutes les tables, insère **toujours** les mêmes données fictives (graine fixe).
- `scripts/make_reference.py` : copie `data/bank.db` vers `reference/bank.db.ref`, calcule le **SHA-256** et l'écrit dans `reference/bank.db.sha256`.

### 7.3 Endpoint d'intégrité

Amendement prioritaire remplaçant toute définition contradictoire :

`GET /integrity` retourne :

```json
{
  "app_version": "1.0.0",
  "db_sha256": "...",
  "app_files_sha256": "...",
  "reference_sha256": "...",
  "app_files_match": true,
  "db_schema_match": true,
  "db_integrity_ok": true,
  "matches_reference": true,
  "timestamp": "..."
}
```

La base évolue avec les transactions : son empreinte brute est uniquement informative.

- `app_files_match` compare l'empreinte déterministe des fichiers de `app/` et `static/` à celle du manifeste.
- `db_schema_match` compare la liste ordonnée des tables et colonnes à celle du manifeste.
- `db_integrity_ok` vaut true seulement si la base s'ouvre et `PRAGMA integrity_check` retourne `ok`.
- `matches_reference` vaut true seulement si les trois booléens ci-dessus sont vrais.
- Les références sont stockées dans `reference/manifest.json`, créé par `make_reference.py`.
- Une base illisible ou corrompue retourne un statut HTTP 200 avec les booléens d'intégrité à false.
- Si `reference/manifest.json` est absent, les trois booléens sont false et la réponse contient `"warning": "reference_missing"`.

### 7.4 Critères de réussite

1. Supprimer `data/bank.db`, lancer `init_db.py` : même état exact qu'avant.
2. `make_reference.py` produit la copie et l'empreinte.
3. `/integrity` indique `matches_reference: true` sur l'état sain.
4. Modifier un fichier de `app/` à la main : `matches_reference` passe à `false`.

## 8. Jalon 3 : Comptes « agent physique » et « admin » avec droits

### 8.1 Comptes de démonstration (fictifs)

| Utilisateur | Mot de passe de démo | Rôle |
|---|---|---|
| `agent_physique` | `Agent#Demo2026` | `agent_physique` |
| `admin` | `Admin#Demo2026` | `admin` |

### 8.2 Matrice de droits

| Action | agent_physique | admin |
|---|---|---|
| Voir clients, comptes, historique | Oui | Oui |
| Créer une transaction | Oui | Oui |
| Voir le panneau d'administration | Non | Oui |
| Lister les utilisateurs | Non | Oui |
| Consulter le journal de connexion | Non | Oui |

### 8.3 Endpoints

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/api/auth/login` | Corps `{username, password}`, retourne `{token, role}` |
| GET | `/api/auth/me` | Utilisateur courant |
| POST | `/api/auth/logout` | Ferme la session |
| GET | `/api/admin/users` | **admin uniquement** |
| GET | `/api/admin/login-logs` | **admin uniquement** |

Le jeton se transmet par l'en-tête `Authorization: Bearer <token>`. Les routes `/api/clients`, `/api/accounts`, `/api/transactions` exigent un jeton valide. Refus : 401 (non connecté) ou 403 (droits insuffisants).

### 8.4 Simulation de l'IP source

Il n'y a pas de vrai réseau : chaque « machine » envoie l'en-tête `X-Source-IP`. Si absent, utiliser l'adresse du client HTTP. IP attendues par le scénario :

| Machine | IP simulée |
|---|---|
| Poste agent physique | `10.0.0.12` |
| Poste admin | `10.0.0.5` |
| Serveur application | `10.0.0.20` |

### 8.5 Journal de connexion (JSON, une ligne par événement)

Fichier `logs/auth.log.jsonl`, et miroir dans la table `login_logs` :

```json
{"timestamp":"2026-12-19T10:15:02Z","event":"login_attempt","username":"admin","source_ip":"10.0.0.12","success":false,"reason":"bad_password"}
```

`reason` ∈ `ok`, `bad_password`, `unknown_user`, `ip_blocked`, `forbidden_role`. **Chaque tentative** (réussie ou non) est journalisée, ainsi que chaque accès refusé à une route admin (`event: "access_denied"`).

### 8.6 Blocage d'IP (point d'accroche pour la supervision)

Un middleware lit `data/blocked_ips.json` (liste de chaînes, vide par défaut) à chaque requête. Si `X-Source-IP` y figure : réponse 403 `{"error":"IP bloquée","code":"IP_BLOCKED"}` et journalisation. Aucun endpoint de modification n'est exposé : l'orchestrateur écrira dans ce fichier.

### 8.7 Critères de réussite

1. L'agent physique se connecte, consulte et crée une transaction, mais reçoit 403 sur `/api/admin/*`.
2. L'admin accède au panneau admin et au journal.
3. Mauvais mot de passe : refus et ligne de journal avec l'IP source.
4. Ajouter `10.0.0.12` à `blocked_ips.json` : toutes les requêtes de cette IP reçoivent 403.
5. Aucun mot de passe en clair dans la base ni dans les journaux.

## 9. Documents à remettre à l'équipe

- **Pour Paysayo (Agent Rx)** : comptes, droits, IP simulées, format exact des journaux, emplacement des fichiers de logs.
- **Pour Mubwaka (Agent de Reprise)** : comment démarrer et arrêter l'application, `/health`, `/integrity`, emplacement de la référence saine, procédure manuelle de restauration.
- **Pour Ngoya (malware simulé)** : comment un compte se connecte en admin (route, corps, réponses attendues).

## 10. Règles de sécurité de la simulation

- Aucune donnée réelle, aucun appel réseau vers l'extérieur.
- Aucun code destiné à fonctionner hors de cet environnement de démo.
- Mots de passe toujours hachés (PBKDF2, sel unique par utilisateur, au moins 100 000 itérations).
