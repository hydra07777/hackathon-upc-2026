# Conteneur A : l'application bancaire d'origine, instrumentee par un capteur.
#
# On ne modifie AUCUNE route. Le capteur est un middleware en lecture seule
# ajoute par `serve_watched.py`.
FROM python:3.11-slim

WORKDIR /app

# Dependances de l'app, plus httpx pour les tests de sante.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt httpx

# Code de l'application.
COPY app/ ./app/
COPY static/ ./static/
COPY scripts/ ./scripts/
COPY start.py serve_watched.py ./

# Le volume partage avec l'agent : journal du capteur + base + liste de blocage.
RUN mkdir -p /shared /app/data /app/logs

# Initialise la base avec le jeu de demo fixe (comptes admin / agent_physique).
RUN python scripts/init_db.py

ENV SENTINELLE_PORT=8000
ENV SENTINELLE_SENSOR_LOG=/shared/requests.jsonl
ENV SENTINELLE_DB_PATH=/app/data/bank.db

EXPOSE 8000

CMD ["python", "serve_watched.py"]
