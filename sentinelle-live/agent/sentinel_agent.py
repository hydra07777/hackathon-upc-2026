"""Agent de surveillance : lit le journal du capteur, enquête, décide, agit.

CONTENEUR SEPARE. L'agent ne touche jamais la base de l'application. Il ne
peut agir que par deux chemins, tous deux fournis par l'application elle-même :

1. `data/blocked_ips.json` — la liste de blocage que l'app relit à chaque
   requête. C'est le seul levier d'action, et c'est l'app qui décide de
   l'appliquer.

2. Un journal de ses propres décisions, pour l'audit.

Il ne modifie jamais le code, jamais la base, jamais les routes.

Le raisonnement suit le même modèle que Sentinelle : l'agent OBSERVE, puis
ENQUÊTE (il pose des questions au journal), puis CONCLUT, puis AGIT.
"""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SENSOR_LOG = Path(os.environ.get("SENTINELLE_SENSOR_LOG", "/shared/requests.jsonl"))
APP_ROOT = Path(os.environ.get("SENTINELLE_APP_ROOT", "/app"))
# Le fichier de blocage est l'unique chemin que l'agent peut ecrire. Il est
# sur un volume distinct de la base de l'application : l'agent ne peut donc
# pas atteindre la base, meme s'il le voulait.
BLOCKED_FILE = Path(os.environ.get(
    "SENTINELLE_BLOCKED_FILE", str(APP_ROOT / "data" / "blocked_ips.json")
))
DECISIONS_LOG = Path(os.environ.get("SENTINELLE_DECISIONS", "/shared/decisions.jsonl"))

# Fenêtre d'analyse glissante, en secondes.
WINDOW_S = int(os.environ.get("SENTINELLE_WINDOW_S", "60"))

# Seuils de décision. Volontairement explicites et justifiables.
BRUTE_FORCE_THRESHOLD = 8        # échecs d'authentification dans la fenêtre
# L'enumeration touche 12 routes, toutes en 403. Un seuil a 20 ne pouvait
# JAMAIS etre atteint : l'attaque n'etait pas detectable. On le fixe a 8,
# ce qui reste tres au-dessus du bruit de fond (une page qui charge une
# dozen de ressources statiques ne declenche rien).
ENUMERATION_THRESHOLD = 8        # routes distinctes touchees en 401/403
EXFILTRATION_THRESHOLD = 3       # lectures de /api/admin/login-logs
SUSPICIOUS_UA = ("sqlmap", "nikto", "nmap", "curl", "python-requests",
                 "python-urllib", "urllib", "gobuster", "wget", "httpie")

# IPs qui ne doivent jamais etre bloquees : l'infrastructure.
# 172.16.0.0/12 est le reseau Docker par defaut : la passerelle (172.18.0.1)
# et les autres conteneurs passent par elle. La bloquer casserait l'acces
# legitime depuis l'hote ET depuis les autres services.
PROTECTED_IPS = {"127.0.0.1", "::1", "10.0.0.20", "172.18.0.1"}


def _is_protected(ip: str) -> bool:
    """Une IP est-elle protegee (infrastructure) ?

    Toute IP du reseau Docker (172.16/12) est protegee : ces adresses sont
    internes a l'infrastructure de test, jamais des attaquants.
    """
    if ip in PROTECTED_IPS:
        return True
    parts = ip.split(".")
    if len(parts) == 4 and parts[0] == "172":
        try:
            second = int(parts[1])
        except ValueError:
            return False
        if 16 <= second <= 31:
            return True
    return False


@dataclass
class Observation:
    """Une requête lue dans le journal du capteur."""

    ts: float
    method: str
    path: str
    status: int
    source_ip: str
    duration_ms: float
    user_agent: str = ""
    query: str | None = None
    has_session: bool = False

    @staticmethod
    def from_json(line: str) -> "Observation | None":
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            return None
        if d.get("noise"):
            return None          # /health, /integrity : pas du métier
        return Observation(
            ts=float(d.get("ts", 0)),
            method=d.get("method", "GET"),
            path=d.get("path", "?"),
            status=int(d.get("status", 0)),
            source_ip=d.get("source_ip", "unknown"),
            duration_ms=float(d.get("duration_ms", 0)),
            user_agent=d.get("user_agent", ""),
            query=d.get("query"),
            has_session=bool(d.get("has_session")),
        )


@dataclass
class Investigation:
    """Une enquête : des questions, des réponses, un verdict."""

    ip: str
    kind: str
    ts: float
    questions: list[dict[str, Any]] = field(default_factory=list)
    verdict: str = ""
    suspicious: bool = False
    severity: str = "info"
    # Avis consultatif du LLM. Il ne decide RIEN : c'est une corroboration
    # affichee a l'operateur, pas un critere de blocage.
    avis: dict[str, Any] | None = None

    def ask(self, label: str, answer: Any, suspicious: bool, why: str) -> None:
        self.questions.append({
            "question": label,
            "reponse": answer,
            "suspect": suspicious,
            "interpretation": why,
        })

    def conclude(self) -> None:
        n_sus = sum(1 for q in self.questions if q["suspect"])
        total = len(self.questions) or 1
        self.suspicious = n_sus / total >= 0.5
        self.verdict = (
            f"{n_sus} réponse(s) suspecte(s) sur {total} : "
            + ("alerte confirmée" if self.suspicious else "rien d'anormal")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": round(self.ts, 3),
            "ip": self.ip,
            "kind": self.kind,
            "questions": self.questions,
            "verdict": self.verdict,
            "suspicious": self.suspicious,
            "severity": self.severity,
            "avis": self.avis,
        }


class Sentinel:
    """Surveille le journal, enquête, bloque si nécessaire."""

    def __init__(self, llm: Any | None = None) -> None:
        self.window: deque[Observation] = deque(maxlen=50_000)
        self.investigations: list[Investigation] = []
        self.blocked: set[str] = set()
        self._offset = 0
        self._head = b""
        self._silence = 0
        # La couche LLM est OPTIONNELLE. Sans elle, l'agent fonctionne
        # exactement pareil, sans avis consultatif.
        self.llm = llm
        self._load_blocked()

    # ------------------------------------------------------------------
    # Lecture du journal
    # ------------------------------------------------------------------

    def _load_blocked(self) -> None:
        try:
            data = json.loads(BLOCKED_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                self.blocked = {str(x) for x in data}
        except (OSError, json.JSONDecodeError):
            self.blocked = set()

    def reload_blocked(self) -> None:
        """Relit la liste de blocage depuis le fichier.

        La liste peut etre modifiee de l'exterieur (remise a zero par un
        operateur, ou par un autre agent). Sans relecture, l'agent garderait
        une IP bloquee en memoire alors qu'elle ne l'est plus, et ne
        l'enqueterait jamais.

        Si la liste a ete VIDEE, on vide aussi la fenetre d'observations :
        sinon les observations d'une attaque precedente restent dans la
        fenetre et l'agent enquete sur un evenement revolu.
        """
        before = set(self.blocked)
        self._load_blocked()
        if before and not self.blocked:
            self.window.clear()
            self.investigations.clear()
            self._offset = 0
            self._head = b""

    def poll(self) -> int:
        """Lit les nouvelles lignes du journal. Retourne le nombre lu.

        Trois protections contre un journal tronque ou remplace entre deux
        cycles (ce que fait une remise a zero de demonstration) :

        1. L'EMPREINTE DE TETE : si les 256 premiers octets changent, le
           journal a ete tronque ou remplace, on repart de zero.
        2. LA TAILLE : si le fichier est plus petit que l'offset, l'offset
           est invalide, on repart de zero.
        3. LE SILENCE : si l'agent ne lit rien pendant plusieurs cycles
           alors que le journal grossit, on suspecte un offset perime et on
           force une relecture complete.

        Sans la protection 3, l'agent restait aveugle : il memorisait un
        offset au-dela de la fin du fichier et ne relisait jamais rien.
        """
        if not SENSOR_LOG.exists():
            return 0

        try:
            with SENSOR_LOG.open("rb") as f:
                head = f.read(256)
            size = SENSOR_LOG.stat().st_size
        except OSError:
            return 0

        rotated = head != self._head
        truncated = size < self._offset

        if rotated or truncated:
            self._offset = 0
            self._head = head

        read = self._read_from_offset()

        # Le journal a grossi mais l'agent n'a rien lu : l'offset est perime.
        # On force la relecture complete.
        if read == 0 and size > self._offset:
            self._silence += 1
            if self._silence >= 2:
                self._offset = 0
                self._head = head
                read = self._read_from_offset()
                self._silence = 0
        elif read > 0:
            self._silence = 0

        return read

    def _read_from_offset(self) -> int:
        read = 0
        with SENSOR_LOG.open("r", encoding="utf-8") as f:
            f.seek(self._offset)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obs = Observation.from_json(line)
                if obs:
                    self.window.append(obs)
                    read += 1
            self._offset = f.tell()
        return read

    def _recent(self, now: float) -> list[Observation]:
        cutoff = now - WINDOW_S
        return [o for o in self.window if o.ts >= cutoff]

    # ------------------------------------------------------------------
    # Enquêtes
    # ------------------------------------------------------------------

    def investigate(self, now: float) -> list[Investigation]:
        """Ouvre une enquête par IP présentant un signal d'anomalie."""
        recent = self._recent(now)
        by_ip: dict[str, list[Observation]] = defaultdict(list)
        for o in recent:
            by_ip[o.source_ip].append(o)

        results: list[Investigation] = []
        for ip, obs in by_ip.items():
            if ip in self.blocked or _is_protected(ip):
                continue
            inv = self._investigate_ip(ip, obs, now)
            if inv:
                results.append(inv)
                self.investigations.append(inv)
        return results

    def _investigate_ip(self, ip: str, obs: list[Observation],
                        now: float) -> Investigation | None:
        failed_auth = [o for o in obs
                       if o.path == "/api/auth/login" and o.status == 401]
        denied = [o for o in obs if o.status in (401, 403)]
        admin_reads = [o for o in obs if "login-logs" in o.path and o.status == 200]
        distinct_paths = {o.path for o in obs}

        # On n'ouvre une enquête que s'il y a un signal. Sinon on ignore.
        if not (len(failed_auth) >= 3 or len(denied) >= 5
                or len(admin_reads) >= 1 or len(distinct_paths) >= 8):
            return None

        if len(failed_auth) >= 3:
            return self._investigate_brute_force(ip, obs, failed_auth, now)
        if len(admin_reads) >= 1:
            return self._investigate_exfiltration(ip, obs, admin_reads, now)
        return self._investigate_enumeration(ip, obs, denied, distinct_paths, now)

    def _investigate_brute_force(self, ip, obs, failed, now) -> Investigation:
        inv = Investigation(ip=ip, kind="brute_force", ts=now, severity="high")

        inv.ask(
            "Combien d'échecs d'authentification dans la fenêtre ?",
            len(failed),
            len(failed) >= BRUTE_FORCE_THRESHOLD,
            f"seuil {BRUTE_FORCE_THRESHOLD} : "
            f"{'dépassé, cadence anormale' if len(failed) >= BRUTE_FORCE_THRESHOLD else 'sous le seuil'}",
        )
        inv.ask(
            "Les tentatives sont-elles rapprochées dans le temps ?",
            round(failed[-1].ts - failed[0].ts, 1) if len(failed) > 1 else 0.0,
            len(failed) > 1 and (failed[-1].ts - failed[0].ts) < len(failed) * 2,
            "une tentative par seconde ou moins : script automatisé",
        )
        inv.ask(
            "Un succès suit-il les échecs ?",
            any(o.path == "/api/auth/login" and o.status == 200 for o in obs),
            any(o.path == "/api/auth/login" and o.status == 200 for o in obs),
            "mot de passe trouvé : compromission en cours",
        )
        inv.ask(
            "L'agent utilisateur est-il un outil d'attaque ?",
            failed[0].user_agent[:60] or "vide",
            any(t in (failed[0].user_agent or "").lower() for t in SUSPICIOUS_UA),
            "outil automatisé reconnu",
        )
        inv.conclude()
        return inv

    def _investigate_exfiltration(self, ip, obs, reads, now) -> Investigation:
        inv = Investigation(ip=ip, kind="exfiltration", ts=now, severity="critical")

        total = sum(
            int((o.query or "").split("limit=")[1].split("&")[0])
            for o in reads if "limit=" in (o.query or "")
        ) or len(reads)

        inv.ask(
            "Combien d'entrées du journal ont été lues ?",
            total,
            total >= 1000,
            "extraction massive du journal de sécurité",
        )
        inv.ask(
            "Combien de requêtes d'extraction ?",
            len(reads),
            len(reads) >= EXFILTRATION_THRESHOLD,
            f"seuil {EXFILTRATION_THRESHOLD}",
        )
        inv.ask(
            "Y a-t-il eu des échecs d'authentification avant ?",
            any(o.status == 401 for o in obs),
            any(o.status == 401 for o in obs),
            "le compte a pu être obtenu par force brute",
        )
        inv.ask(
            "L'IP est-elle celle d'un administrateur légitime ?",
            ip,
            ip != "10.0.0.5",
            "IP attendue pour un administrateur : 10.0.0.5",
        )
        inv.conclude()
        return inv

    def _investigate_enumeration(self, ip, obs, denied, paths, now) -> Investigation:
        inv = Investigation(ip=ip, kind="enumeration", ts=now, severity="medium")

        inv.ask(
            "Combien de routes distinctes testées ?",
            len(paths),
            len(paths) >= ENUMERATION_THRESHOLD,
            f"balayage systématique des routes (seuil {ENUMERATION_THRESHOLD})",
        )
        inv.ask(
            "Combien de refus (401/403) ?",
            len(denied),
            len(denied) >= ENUMERATION_THRESHOLD,
            f"seuil {ENUMERATION_THRESHOLD}",
        )
        inv.ask(
            "L'agent utilisateur est-il un outil d'attaque ?",
            obs[0].user_agent[:60] or "vide",
            any(t in (obs[0].user_agent or "").lower() for t in SUSPICIOUS_UA),
            "outil automatisé reconnu",
        )
        inv.conclude()
        return inv

    # ------------------------------------------------------------------
    # Action
    # ------------------------------------------------------------------

    def block(self, ip: str, reason: str, now: float,
              avis: dict[str, Any] | None = None) -> bool:
        """Ajoute une IP à la liste de blocage de l'application."""
        if _is_protected(ip):
            self._log_decision(ip, "refuse", f"IP protégée : {reason}", now, avis)
            return False
        # Deja bloquee : rien a faire. C'est le seul garde-fou necessaire.
        # Un garde temporel (30 s) rendait l'agent inoperant apres une remise a
        # zero : la liste etait vide mais l'agent se souvenait d'une decision
        # recente et refusait de re-bloquer une IP qui ne l'etait plus.
        if ip in self.blocked:
            return False

        self.blocked.add(ip)
        try:
            BLOCKED_FILE.parent.mkdir(parents=True, exist_ok=True)
            BLOCKED_FILE.write_text(
                json.dumps(sorted(self.blocked), indent=2), encoding="utf-8"
            )
        except OSError as exc:
            self._log_decision(ip, "erreur", f"écriture impossible : {exc}", now)
            return False

        self._log_decision(ip, "bloque", reason, now, avis)
        return True

    def _log_decision(self, ip: str, action: str, reason: str, now: float,
                      avis: dict[str, Any] | None = None) -> None:
        entry = {
            "ts": round(now, 3),
            "ip": ip,
            "action": action,
            "reason": reason,
        }
        # L'avis du LLM est journalise AVEC la decision. On garde le texte
        # brut pour que l'operateur puisse voir ce que le modele a reellement
        # repondu, et pas seulement l'avis parse.
        if avis:
            entry["avis"] = avis.get("opinion")
            entry["justification"] = avis.get("justification")
            entry["provider"] = avis.get("provider")
            entry["model"] = avis.get("model")
            entry["latency_ms"] = avis.get("latency_ms")
            # La reflexion du modele, section par section. C'est ce que
            # l'operateur relit pour comprendre POURQUOI l'agent a agi.
            if avis.get("mesures"):
                entry["reflexion_mesures"] = avis.get("mesures")
            if avis.get("objection"):
                entry["reflexion_objection"] = avis.get("objection")
            if avis.get("conclusion"):
                entry["reflexion_conclusion"] = avis.get("conclusion")
            entry["avis_brut"] = avis.get("raw", "")
        try:
            DECISIONS_LOG.parent.mkdir(parents=True, exist_ok=True)
            with DECISIONS_LOG.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Cycle
    # ------------------------------------------------------------------

    def cycle(self) -> dict[str, Any]:
        """Un cycle : lire, enquêter, agir."""
        now = time.time()
        # La liste de blocage peut avoir ete reinitialisee de l'exterieur.
        self.reload_blocked()
        read = self.poll()
        investigations = self.investigate(now)

        acted = []
        for inv in investigations:
            # Avis consultatif du LLM : il commente les mesures, il ne decide
            # rien. L'action ci-dessous ne depend QUE du verdict du code.
            self._ask_llm(inv, now)
            if inv.suspicious:
                if self.block(inv.ip, f"{inv.kind} — {inv.verdict}", now, inv.avis):
                    acted.append(inv.ip)

        return {
            "ts": now,
            "lues": read,
            "enquetes": [i.to_dict() for i in investigations],
            "bloquees": acted,
            "total_bloquees": sorted(self.blocked),
            "diagnostic": self.diagnose(now),
        }

    def _ask_llm(self, inv: Investigation, now: float) -> None:
        """Interroge le LLM pour un avis consultatif.

        Aucun exception ne sort : si le provider est hors service ou la cle
        absente, l'enquete reste valide et l'avis est simplement omis.
        """
        if self.llm is None:
            return
        try:
            from llm_opinion import ask_opinion

            inv.avis = ask_opinion(self.llm, inv.to_dict(), now)
        except Exception as exc:
            inv.avis = {
                "opinion": "incertain",
                "justification": f"echec de l'appel : {type(exc).__name__}",
                "provider": "erreur",
                "model": "-",
                "latency_ms": 0,
                "raw": "",
            }

    def diagnose(self, now: float) -> list[dict[str, Any]]:
        """Compteurs par IP : pourquoi une enquete s'ouvre ou non.

        Sans ce diagnostic, un echec intermittent est impossible a expliquer :
        on voit « 0 enquete » mais pas pourquoi.
        """
        recent = self._recent(now)
        by_ip: dict[str, list[Observation]] = defaultdict(list)
        for o in recent:
            by_ip[o.source_ip].append(o)

        out = []
        for ip, obs in by_ip.items():
            if _is_protected(ip):
                continue
            failed = [o for o in obs
                      if o.path == "/api/auth/login" and o.status == 401]
            denied = [o for o in obs if o.status in (401, 403)]
            reads = [o for o in obs if "login-logs" in o.path and o.status == 200]
            paths = {o.path for o in obs}
            out.append({
                "ip": ip,
                "obs": len(obs),
                "echecs401": len(failed),
                "refus": len(denied),
                "lectures_journal": len(reads),
                "paths_distincts": len(paths),
                "deja_bloquee": ip in self.blocked,
                # Conditions d'ouverture d'enquete.
                "ouvre_si_echecs>=3": len(failed) >= 3,
                "ouvre_si_refus>=5": len(denied) >= 5,
                "ouvre_si_paths>=8": len(paths) >= 8,
            })
        return out
