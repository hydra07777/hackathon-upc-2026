# Paysayo — surveillance Sentinelle

## Comptes et droits

| Compte | Mot de passe | Rôle |
|---|---|---|
| `agent_physique` | `Agent#Demo2026` | Consultation des clients/comptes et transactions |
| `admin` | `Admin#Demo2026` | Tous les droits bancaires, utilisateurs et journal |

Matrice : un agent physique reçoit 403 sur `/api/admin/users` et
`/api/admin/login-logs`. L'administrateur peut consulter les deux.

## IP simulées

- Poste agent physique : `10.0.0.12`
- Poste admin : `10.0.0.5`
- Serveur application : `10.0.0.20`

Envoyer `X-Source-IP`. Sans en-tête ou avec une valeur invalide, l'application
utilise l'adresse du client HTTP.

## Journaux

Lignes JSON dans `logs/auth.log.jsonl`, une ligne par événement.
Les tentatives sont aussi dans la table SQLite `login_logs`.

Valeurs `event` : `login_attempt`, `access_denied`, `request_blocked`, `logout`.
Valeurs `reason` : `ok`, `bad_password`, `unknown_user`, `ip_blocked`.

Exemple de connexion réussie :

```json
{"timestamp":"2026-12-19T10:15:02Z","event":"login_attempt","username":"admin","source_ip":"10.0.0.5","success":true,"reason":"ok"}
```

Exemple d'échec :

```json
{"timestamp":"2026-12-19T10:15:05Z","event":"login_attempt","username":"admin","source_ip":"10.0.0.12","success":false,"reason":"bad_password"}
```

Exemple d'accès refusé :

```json
{"timestamp":"2026-12-19T10:16:00Z","event":"access_denied","username":"agent_physique","source_ip":"10.0.0.12","success":false,"reason":"access_denied","route":"/api/admin/users"}
```

Exemple de requête bloquée :

```json
{"timestamp":"2026-12-19T10:17:00Z","event":"request_blocked","username":null,"source_ip":"10.0.0.12","success":false,"reason":"ip_blocked","route":"/api/clients"}
```
