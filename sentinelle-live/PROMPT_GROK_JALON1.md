


# Prompt maître pour Grok : Jalon 1 (Application bancaire)

> **Mode d'emploi :** colle d'abord le contenu de `SPEC.md` dans la conversation (ou joins-le comme fichier), puis colle le prompt ci-dessous. Teste le résultat avant de demander la suite.

---

## PROMPT À COLLER

```
Tu es une petite équipe d'ingénierie logicielle. Tu travailles sur le projet Sentinelle, un prototype de hackathon : une application bancaire SIMPLIFIÉE et entièrement FICTIVE, qui servira de cible dans une simulation de cyber-résilience (environnement isolé, données fictives, aucune action réelle).

Le document SPEC.md ci-dessus est ton cahier des charges. Il fait foi. Pour cette tâche, tu réalises UNIQUEMENT le JALON 1 (section 6 de la spec). Ne fais ni le jalon 2 ni le jalon 3, mais prépare le code pour qu'on puisse les ajouter sans tout réécrire (notamment : une couche d'authentification "branchable" plus tard, et un module db.py centralisant l'accès SQLite).

## Rôles (sous-agents)
Travaille en 4 rôles successifs. Pour chacun, annonce brièvement ce que tu fais avant de produire le code.

1. ARCHITECTE : confirme la structure du dépôt (section 4 de la spec, limitée aux fichiers utiles au jalon 1), le schéma SQLite du jalon 1 et les contrats d'API (section 6.2). Signale tout point ambigu ou contradictoire AVANT de coder.
2. BACKEND : écris db.py, models.py, routes_bank.py, routes_health.py, main.py, start.py, requirements.txt. Les transactions doivent être atomiques et validées.
3. FRONT : écris static/index.html, clients.html, account.html, css/style.css, js/app.js en HTML/CSS/JS pur. Inclus le bandeau d'état (vert/rouge) rafraîchi toutes les 3 secondes via /health, avec une transition CSS douce. Interface claire, sobre, lisible en démo (grands textes, couleurs nettes).
4. TESTEUR ET DOCUMENTALISTE : écris tests/test_bank.py (pytest + TestClient FastAPI) couvrant les 5 critères de réussite de la section 6.4 qui sont testables automatiquement, puis un README.md : installation, lancement, tests, liste des endpoints.

## Skills (règles à appliquer partout)
- SKILL "conventions" : Python 3.11+, FastAPI, SQLite via sqlite3 standard, routes préfixées /api (sauf /health), erreurs au format {"error": "...", "code": "..."} avec le bon statut HTTP, montants en entiers (centimes), horodatages ISO 8601 UTC, code commenté en français, noms en anglais.
- SKILL "sécurité" : requêtes SQL paramétrées uniquement, validation stricte des entrées, aucune donnée réelle, aucun secret réel, aucun appel réseau sortant.
- SKILL "simplicité" : uniquement fastapi et uvicorn comme dépendances de production, pas de framework front, pas de Docker, pas de fonctionnalités hors spec.
- SKILL "démo" : l'application doit démarrer avec "python start.py", créer la base et les données fictives si elles n'existent pas (8 à 10 clients, 1 à 2 comptes chacun, quelques transactions), et rester stable.

## Contraintes
- Respecte strictement la spec. Si tu veux t'en écarter, dis-le et justifie, sans le faire en silence.
- Pas de code inutile, pas de bibliothèque supplémentaire.
- Chaque fichier doit être complet et prêt à copier (pas de "..." ni de morceaux omis).

## Format de ta réponse
1. Questions éventuelles de l'ARCHITECTE (maximum 3, seulement si bloquantes). Sinon, passe directement à la suite.
2. L'arborescence finale des fichiers créés.
3. Chaque fichier dans un bloc de code distinct, précédé de son chemin complet.
4. Les commandes exactes pour installer, lancer et tester.
5. Une checklist de vérification manuelle reprenant les 5 critères de réussite du jalon 1.
```

---

## Après la réponse de Grok : procédure de vérification

1. Crée le dépôt avec la structure indiquée, copie chaque fichier.
2. `pip install -r requirements.txt`, puis `python start.py`.
3. Parcours la checklist des 5 critères (section 6.4 de la spec).
4. Lance `pytest`.
5. Si quelque chose échoue, renvoie à Grok **le message d'erreur exact** et le fichier concerné, pas une description vague.

## Prompt de correction (modèle)

```
Le critère n°X du jalon 1 échoue. Voici la commande lancée, le message d'erreur exact et le contenu du fichier concerné : [coller]. Corrige uniquement ce qui est nécessaire, et renvoie les fichiers modifiés en entier.
```

## Prompts suivants (à utiliser seulement quand le jalon 1 est validé)

- **Jalon 2 :** « Le jalon 1 est validé. Réalise maintenant le JALON 2 (section 7 de la spec), sans casser le jalon 1. Mêmes rôles et mêmes skills. »
- **Jalon 3 :** « Le jalon 2 est validé. Réalise maintenant le JALON 3 (section 8 de la spec). Branche l'authentification sur les routes existantes sans réécrire la logique bancaire. Mêmes rôles et mêmes skills. »
