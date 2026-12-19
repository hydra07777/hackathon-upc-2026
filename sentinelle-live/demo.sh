#!/usr/bin/env bash
# Scenario de demonstration Sentinelle Live, en une commande.
#
# Usage :
#   ./demo.sh              -> le scenario complet (brute-force)
#   ./demo.sh enum         -> balayage des routes
#   ./demo.sh exfil        -> extraction du journal
#   ./demo.sh clean        -> remet tout a zero
#
# A lancer depuis le dossier sentinelle-live.

set -e
cd "$(dirname "$0")"

AGENT_WAIT_S="${AGENT_WAIT_S:-8}"
MODE="${1:-brute_force}"

if [ "$MODE" = "clean" ]; then
  echo "=== Remise a zero ==="
  docker compose down -v >/dev/null 2>&1 || true
  docker compose up -d
  echo "  monde neuf, aucune IP bloquee"
  exit 0
fi

echo "======================================================================"
echo "  SENTINELLE LIVE — $MODE"
echo "======================================================================"

# 1. Partir d'un etat neuf : sans ca, l'IP est deja bloquee du test precedent
#    et l'agent l'ignore (il ne re-bloque pas ce qui l'est deja).
#
#    L'ORDRE COMPTE : on vide d'abord la liste de blocage, on laisse l'agent
#    faire un cycle pour qu'il vide sa fenetre, PUIS on tronque le journal.
#    Dans l'autre sens, l'agent lit un fichier en cours de troncature et
#    memorise une empreinte de tete qui ne correspond plus a rien.
echo
echo "  1. Remise a zero de l'etat..."
docker compose exec -T app sh -c 'echo "[]" > /app/blocked/blocked_ips.json'
sleep 3
docker compose exec -T app sh -c ': > /shared/requests.jsonl' 2>/dev/null || true
docker compose exec -T app sh -c ': > /shared/decisions.jsonl' 2>/dev/null || true
sleep 3
echo "     aucune IP bloquee, journaux vides"

# 2. Montrer que l'attaque passe avant toute protection
echo
echo "  2. AVANT protection :"
docker compose exec -T attack python -c "
import urllib.request, urllib.error, json
req = urllib.request.Request('http://app:8000/api/auth/login',
  data=json.dumps({'username':'admin','password':'Admin#Demo2026'}).encode(),
  headers={'Content-Type':'application/json','X-Source-IP':'10.9.9.9'}, method='POST')
try:
    with urllib.request.urlopen(req, timeout=5) as r: print('     10.9.9.9 ->', r.status)
except urllib.error.HTTPError as e: print('     10.9.9.9 ->', e.code)
"

# 3. Lancer l'attaque reelle
echo
echo "  3. ATTAQUE :"
docker compose exec -T attack python /app/agent/attacks.py "$MODE" 2>&1 | sed 's/^/     /'

# 4. Laisser l'agent lire, enqueter, decider
echo
echo "  4. AGENT (attente de 2 cycles)... "
sleep 7

echo
echo "     Decision :"
docker compose exec -T app cat /shared/decisions.jsonl 2>/dev/null | tail -1 | sed 's/^/     /'
echo
echo "     Enquete :"
# On cherche le DERNIER cycle qui contient une enquete. Prendre le dernier
# log tout court ne suffit pas : l'agent continue de tourner et emet des
# cycles vides apres la decision.
docker compose logs agent --tail 200 2>/dev/null \
  | grep -o '{"ts".*}' \
  | python -c "
import sys, json
meilleure = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        d = json.loads(line)
    except Exception:
        continue
    if d.get('enquetes'):
        meilleure = d
if meilleure is None:
    print('     (aucune enquete)')
    raise SystemExit
for inv in meilleure['enquetes']:
    print(f\"     ENQUETE {inv['kind']} sur {inv['ip']} [{inv['severity']}]\")
    for q in inv['questions']:
        mark = 'SUSPECT ' if q['suspect'] else 'rassurant'
        print(f\"       [{mark}] {q['question']}\")
        print(f\"                  {q['reponse']} -> {q['interpretation']}\")
    print(f\"       VERDICT : {inv['verdict']}\")
    avis = inv.get('avis')
    if avis:
        print()
        print(f\"       REFLEXION DU MODELE ({avis.get('provider')}/{avis.get('model')}, {avis.get('latency_ms')} ms)\")
        print()
        mesures = avis.get('mesures') or ''
        if mesures:
            print('       [MESURES] ce que dit chaque mesure')
            for ligne in mesures.splitlines():
                if ligne.strip():
                    print(f\"         {ligne.strip()}\")
            print()
        objection = avis.get('objection') or ''
        if objection:
            print('       [OBJECTION] ce qui pourrait infirmer cette analyse')
            for ligne in objection.splitlines():
                if ligne.strip():
                    print(f\"         {ligne.strip()}\")
            print()
        conclusion = avis.get('conclusion') or avis.get('justification', '')
        if conclusion:
            print(f\"       [CONCLUSION] {conclusion.strip()}\")
        print()
        print(f\"       -> avis {str(avis.get('opinion','')).upper()} ({avis.get('provider')})\")
        print(f\"       -> la decision de bloquer vient du CODE, pas du modele\")
"

# 5. Verifier que le blocage est reellement applique
echo
echo "  5. VERIFICATION :"
docker compose exec -T attack python -c "
import urllib.request, urllib.error, json
def t(ip):
    req = urllib.request.Request('http://app:8000/api/auth/login',
      data=json.dumps({'username':'admin','password':'Admin#Demo2026'}).encode(),
      headers={'Content-Type':'application/json','X-Source-IP':ip}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=5) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
b = t('10.9.9.9'); l = t('10.0.0.5')
print(f'     IP malveillante 10.9.9.9 -> {b}  (attendu 403)')
print(f'     IP legitime     10.0.0.5 -> {l}  (attendu 200)')
print()
if '$MODE' == 'usurpation_ip':
    print('     RESULTAT : NON DETECTABLE (vulnerabilite demontree, pas une attaque)')
    print('     Cette attaque ne fait qu une requete : rien a correler.')
elif b == 403 and l == 200:
    print('     RESULTAT : OK')
else:
    print(f'     RESULTAT : ECHEC ({b}/{l})')
"

echo
echo "======================================================================"
