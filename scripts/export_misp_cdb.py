#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
export_misp_cdb.py - MISP2Wazuh, phase 1 : export des IoC MISP vers des listes CDB Wazuh.

Etapes :
  1. Recuperation paginee des attributs "to_ids" via l'API REST (/attributes/restSearch).
  2. Normalisation par liste cible : misp_ip, misp_domain, misp_md5, misp_sha1, misp_sha256.
  3. Verification contre les warninglists MISP :
       - IP et domaines via /warninglists/checkValue, avec un cache persistant (seuls les nouveaux
         IoC sont verifies ; cache invalide des que les warninglists changent) ;
       - hashes compares localement aux quelques warninglists qui les concernent.
     En cas de coupure, le script attend que MISP reponde a nouveau puis renvoie le meme lot.
  4. Politique a deux niveaux (warninglist_tiers.yml) :
       - liste "hard" (benigne) -> IoC EXCLU ; pour un domaine, seulement si la correspondance est
         EXACTE (evil.blogspot.com n'est pas exclu parce que blogspot.com est populaire) ;
       - autre correspondance   -> IoC GARDE, valeur CDB "misp_wl" (infra partagee, alerte de niveau 7) ;
       - aucune correspondance  -> IoC GARDE, valeur CDB "misp" (alerte de niveau 12).
  5. Garde-fou : refus d'ecrire si une liste perd brutalement trop d'entrees (panne MISP, cle invalide...).
  6. Ecriture atomique de chaque liste, uniquement si son contenu a change.
  7. Metriques JSON et fichier d'audit des exclusions (aussi en --dry-run).

Usage :
  python3 export_misp_cdb.py --dry-run            # calcule tout, n'ecrit aucune liste CDB
  python3 export_misp_cdb.py                      # ecrit les listes si elles ont change
  python3 export_misp_cdb.py --restart-manager    # ... et redemarre wazuh-manager si necessaire

Codes de sortie : 0 = succes, 1 = erreur, 2 = garde-fou declenche (aucune liste ecrite), 130 = interrompu.
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

__version__ = "1.1.1"

# Types MISP exportes -> (index de la partie de la valeur, liste cible).
# Les types composites ("domain|ip", "filename|sha256"...) sont decoupes sur "|".
TYPE_MAP = {
    "ip-dst": [(0, "ip")],
    "ip-src": [(0, "ip")],
    "ip-dst|port": [(0, "ip")],
    "ip-src|port": [(0, "ip")],
    "domain": [(0, "domain")],
    "hostname": [(0, "domain")],
    "hostname|port": [(0, "domain")],
    "domain|ip": [(0, "domain"), (1, "ip")],
    "md5": [(0, "md5")],
    "sha1": [(0, "sha1")],
    "sha256": [(0, "sha256")],
    "filename|md5": [(1, "md5")],
    "filename|sha1": [(1, "sha1")],
    "filename|sha256": [(1, "sha256")],
}

LIST_NAMES = {
    "ip": "misp_ip",
    "domain": "misp_domain",
    "md5": "misp_md5",
    "sha1": "misp_sha1",
    "sha256": "misp_sha256",
}

HASH_KINDS = ("md5", "sha1", "sha256")
HASH_ATTRIBUTE_TYPES = {"md5", "sha1", "sha256", "filename|md5", "filename|sha1", "filename|sha256"}

HASH_PATTERNS = {
    "md5": re.compile(r"^[0-9a-f]{32}$"),
    "sha1": re.compile(r"^[0-9a-f]{40}$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
}

# Labels de 1 a 63 caracteres (underscore tolere : frequent dans les domaines malveillants),
# TLD alphanumerique (punycode "xn--" inclus), 253 caracteres au total.
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
)

CDB_VALUE_CLEAN = "misp"
CDB_VALUE_SHARED = "misp_wl"

log = logging.getLogger("misp2wazuh.export")


# --------------------------------------------------------------------------- journalisation

class JsonFormatter(logging.Formatter):
    """Une ligne JSON par evenement : exploitable par journald, Wazuh ou n'importe quel SIEM."""

    def format(self, record):
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        payload.update(getattr(record, "ctx", {}))
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(fmt):
    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])


def ctx(event, **fields):
    return {"ctx": {"event": event, **fields}}


# --------------------------------------------------------------------------- normalisation

def normalize_ip(raw):
    """
    Transforme une IP ou un CIDR MISP en cles CDB pour lookup="address_match_key".
    Retourne (cles, valeur_a_verifier_dans_les_warninglists, raison_du_rejet).
    Wazuh ne sait matcher que des IP exactes ou des prefixes d'octets ("1.2.3.").
    """
    try:
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        return [], None, "ip_invalide"
    if not net.is_global:
        return [], None, "ip_non_routable"          # RFC 1918, loopback, CGNAT, reserve...
    if net.num_addresses == 1:
        ip = str(net.network_address)
        return [ip], ip, None
    if net.version == 4 and net.prefixlen in (16, 24):
        octets = str(net.network_address).split(".")[: net.prefixlen // 8]
        return [".".join(octets) + "."], str(net.network_address), None
    if net.version == 4 and net.prefixlen > 24:
        # Petit reseau (128 adresses max) : on enumere les adresses.
        return [str(addr) for addr in net], str(net.network_address), None
    return [], None, "cidr_non_supporte"           # /8, /20, IPv6 /64... trop large ou non exprimable


def normalize_domain(raw):
    value = raw.strip().rstrip(".").lower()
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return [], None, "domaine_invalide"
    if not DOMAIN_PATTERN.match(value):
        return [], None, "domaine_invalide"
    return [value], value, None


def make_hash_normalizer(kind):
    pattern = HASH_PATTERNS[kind]

    def normalize(raw):
        value = raw.strip().lower()
        if not pattern.match(value):
            return [], None, f"{kind}_invalide"
        return [value], value, None

    return normalize


NORMALIZERS = {
    "ip": normalize_ip,
    "domain": normalize_domain,
    "md5": make_hash_normalizer("md5"),
    "sha1": make_hash_normalizer("sha1"),
    "sha256": make_hash_normalizer("sha256"),
}


# --------------------------------------------------------------------------- acces MISP

def read_api_key(path):
    key = os.environ.get("MISP2WAZUH_KEY") or Path(path).read_text(encoding="utf-8").strip()
    if len(key) != 40 or not key.isalnum():
        raise ValueError(f"cle API invalide (40 caracteres alphanumeriques attendus) : {path}")
    return key


def build_session(api_key, ca_cert, retries, retry_slow_responses=True):
    """
    Session HTTP avec verification TLS et reprises automatiques (backoff exponentiel).
    retry_slow_responses=False : pas de reprise automatique sur timeout ni sur 5xx. Utilise pour
    checkValue, dont les echecs sont geres explicitement (attente de MISP, puis renvoi du lot).
    """
    session = requests.Session()
    session.headers.update({
        "Authorization": api_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": f"misp2wazuh-export/{__version__}",
    })
    session.verify = ca_cert
    retry = Retry(
        total=retries,
        connect=retries,
        read=1 if retry_slow_responses else 0,
        status=retries if retry_slow_responses else 0,
        backoff_factor=2,                                    # 2 s, 4 s, 8 s...
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "POST"}),          # restSearch/checkValue sont des lectures
        raise_on_status=False,
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    session.mount("http://", HTTPAdapter(max_retries=retry))
    return session


def fetch_attributes(session, base_url, page_size):
    """Generateur : renvoie les attributs to_ids, page par page, pour ne pas surcharger MISP."""
    page = 1
    while True:
        body = {
            "returnFormat": "json",
            "type": sorted(TYPE_MAP),
            "to_ids": 1,
            "deleted": 0,
            "enforceWarninglist": 0,      # la politique warninglist est appliquee ici, pas par MISP
            "limit": page_size,
            "page": page,
        }
        resp = session.post(f"{base_url}/attributes/restSearch", json=body, timeout=(10, 300))
        resp.raise_for_status()
        attributes = resp.json().get("response", {}).get("Attribute", [])
        log.info("page %d : %d attributs", page, len(attributes), extra=ctx("fetch_page", page=page,
                                                                            count=len(attributes)))
        yield from attributes
        if len(attributes) < page_size:
            return
        page += 1


def is_enabled(warninglist):
    return str(warninglist.get("enabled")).lower() in ("true", "1")


def fetch_warninglist_index(session, base_url):
    resp = session.get(f"{base_url}/warninglists/index", timeout=(10, 120))
    resp.raise_for_status()
    lists = [item.get("Warninglist", item) for item in resp.json().get("Warninglists", [])]
    if not lists:
        raise ValueError("aucune warninglist renvoyee par /warninglists/index")
    return lists


def warninglists_fingerprint(index):
    """
    Empreinte de l'etat des warninglists (id, version, activation de chaque liste).
    Si une liste est mise a jour, activee ou desactivee, l'empreinte change et le cache est invalide.
    """
    items = sorted(f"{wl.get('id')}:{wl.get('version')}:{is_enabled(wl)}" for wl in index)
    return hashlib.sha256("\n".join(items).encode("utf-8")).hexdigest()


def load_local_hash_lists(session, base_url, index):
    """
    Les hashes representent plus de la moitie des valeurs a verifier (~90 000 au premier dry-run)
    pour une poignee de correspondances. On telecharge les quelques warninglists qui concernent les
    hashes et on compare localement : le premier passage est deux fois plus court.

    Retourne {hash: [(nom_liste, valeur_correspondante)]}, ou None si on ne peut pas garantir le meme
    resultat que MISP (champ valid_attributes absent, liste de hashes qui n'est pas de type "string") :
    les hashes passent alors par l'API comme le reste.
    """
    if not any("valid_attributes" in wl for wl in index):
        log.info("valid_attributes absent de l'index : hashes verifies via l'API", extra=ctx("hash_check_remote"))
        return None
    lookup, used = {}, []
    for wl in index:
        if not is_enabled(wl):
            continue
        attributes = {a.strip() for a in str(wl.get("valid_attributes", "")).split(",")}
        if not attributes & HASH_ATTRIBUTE_TYPES:
            continue
        if wl.get("type") != "string":
            log.info("warninglist '%s' de type %s : hashes verifies via l'API", wl.get("name"), wl.get("type"),
                     extra=ctx("hash_check_remote", warninglist=wl.get("name")))
            return None
        resp = session.get(f"{base_url}/warninglists/view/{wl['id']}", timeout=(10, 120))
        resp.raise_for_status()
        entries = resp.json().get("Warninglist", {}).get("WarninglistEntry", [])
        for entry in entries:
            value = str(entry.get("value", "")).strip().lower()
            if value:
                lookup.setdefault(value, []).append((wl.get("name", "?"), value))
        used.append(f"{wl.get('name')} ({len(entries)})")
    log.info("hashes verifies localement contre %d warninglists : %s", len(used), ", ".join(used),
             extra=ctx("hash_check_local", warninglists=used))
    return lookup


# --------------------------------------------------------------------------- cache warninglists

class WarninglistCache:
    """
    Cache persistant {valeur: [[liste, valeur_correspondante], ...]} entre deux executions.
    Sans lui, chaque export reverifie toutes les valeurs (1 h 17 au premier dry-run) ; avec lui, seuls
    les nouveaux IoC sont verifies. Il est invalide des que l'empreinte des warninglists change.
    """

    FORMAT = 2

    def __init__(self, path, fingerprint):
        self.path = Path(path) if path else None
        self.fingerprint = fingerprint
        self.entries = {}
        self.status = "valide"
        if self.path is None:
            self.status = "desactive"
            return
        if not self.path.exists():
            self.status = "absent"
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.status = "illisible"
            return
        if data.get("format") != self.FORMAT or data.get("fingerprint") != fingerprint:
            self.status = "invalide_warninglists_modifiees"
            return
        self.entries = data.get("entries", {})

    def save(self):
        if self.path is None:
            return
        payload = {
            "format": self.FORMAT,
            "fingerprint": self.fingerprint,
            "saved": datetime.now(timezone.utc).isoformat(),
            "entries": self.entries,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(self.path, json.dumps(payload, separators=(",", ":")).encode("utf-8"), mode=0o600)


def check_warninglists(session, base_url, values, cache, batch_size, timeout, max_wait, save_every=10):
    """
    Verifie via /warninglists/checkValue les valeurs absentes du cache.

    Gestion des echecs (timeout, connexion coupee, erreur 5xx) :
      1. on verifie que MISP repond (/servers/getVersion) et on attend son retour si besoin
         (jusqu'a max_wait secondes) : une coupure ne fait perdre ni le lot ni l'export ;
      2. on renvoie le meme lot ;
      3. si le lot echoue encore alors que MISP repond, c'est ce lot qui pose probleme :
         on le coupe en deux, recursivement, pour isoler la valeur fautive.
    Le cache est sauvegarde regulierement et aussi en cas d'interruption : rien n'est perdu.

    Retourne (matches, unchecked, stats) :
      matches   = {valeur: [(liste, valeur_correspondante)]} pour les valeurs touchees ;
      unchecked = valeurs qu'on n'a pas pu verifier (traitees comme "soft" par l'appelant).
    """
    pending = sorted(v for v in values if v not in cache.entries)
    unchecked = set()
    state = {"done": 0, "batches": 0, "waited_s": 0, "splits": 0}
    started = time.monotonic()

    def misp_is_up():
        try:
            return session.get(f"{base_url}/servers/getVersion", timeout=(5, 15)).status_code == 200
        except requests.RequestException:
            return False

    def wait_for_misp():
        waited, delay = 0, 10
        while not misp_is_up():
            if waited >= max_wait:
                raise RuntimeError(f"MISP injoignable depuis {waited} s : arret (verifications deja faites "
                                   f"conservees dans le cache)")
            log.warning("MISP ne repond pas : nouvel essai dans %d s", delay, extra=ctx("misp_down", waited=waited))
            time.sleep(delay)
            waited += delay
            delay = min(delay * 2, 60)
        if waited:
            state["waited_s"] += waited
            log.info("MISP de nouveau joignable apres %d s", waited, extra=ctx("misp_back", waited=waited))

    def check(batch, attempt=1):
        try:
            resp = session.post(f"{base_url}/warninglists/checkValue", json=batch, timeout=(10, timeout))
            resp.raise_for_status()
            data = resp.json()
        except (requests.Timeout, requests.ConnectionError, requests.HTTPError) as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status is not None and status < 500:
                raise                                       # 401/403 : cle invalide, inutile d'insister
            wait_for_misp()
            if attempt == 1:
                log.warning("lot de %d valeurs en echec (%s) : renvoi", len(batch), type(exc).__name__,
                            extra=ctx("warninglist_batch_retry", size=len(batch)))
                return check(batch, attempt=2)
            if len(batch) == 1:
                unchecked.add(batch[0])
                log.warning("valeur non verifiee apres deux echecs : %s", batch[0],
                            extra=ctx("warninglist_value_failed", value=batch[0]))
                return
            state["splits"] += 1
            log.warning("lot de %d valeurs encore en echec alors que MISP repond : decoupage en deux",
                        len(batch), extra=ctx("warninglist_batch_split", size=len(batch)))
            half = len(batch) // 2
            check(batch[:half])
            check(batch[half:])
            return
        found = data if isinstance(data, dict) else {}       # MISP renvoie [] quand rien ne correspond
        for value in batch:
            cache.entries[value] = sorted({(m.get("name", "?"), m.get("matched", ""))
                                           for m in (found.get(value) or [])})
        state["done"] += len(batch)

    try:
        for start in range(0, len(pending), batch_size):
            check(pending[start:start + batch_size])
            state["batches"] += 1
            if state["batches"] % save_every == 0:
                cache.save()
            log.info("warninglists : %d/%d nouvelles valeurs verifiees (%d deja en cache)",
                     min(start + batch_size, len(pending)), len(pending), len(values) - len(pending),
                     extra=ctx("warninglist_batch", done=min(start + batch_size, len(pending)),
                               total=len(pending)))
    finally:
        # Purge des valeurs qui ne sont plus dans MISP, puis sauvegarde (meme apres Ctrl+C ou erreur).
        cache.entries = {v: cache.entries[v] for v in values if v in cache.entries}
        cache.save()

    matches = {v: [tuple(m) for m in cache.entries[v]] for v in values if cache.entries.get(v)}
    stats = {
        "cache": cache.status,
        "empreinte": cache.fingerprint[:12],
        "valeurs_api": len(values),
        "deja_en_cache": len(values) - len(pending),
        "verifiees_ce_passage": state["done"],
        "non_verifiees": len(unchecked),
        "attente_misp_s": state["waited_s"],
        "lots_decoupes": state["splits"],
        "duree_s": round(time.monotonic() - started, 1),
    }
    return matches, unchecked, stats


# --------------------------------------------------------------------------- politique

def load_hard_patterns(path):
    with open(path, encoding="utf-8") as handle:
        config = yaml.safe_load(handle) or {}
    patterns = config.get("hard_exclude") or []
    if not patterns:
        raise ValueError(f"aucun motif 'hard_exclude' dans {path}")
    return [re.compile(p, re.IGNORECASE) for p in patterns]


def classify(value, matches, hard_patterns, kind):
    """
    Retourne (niveau, listes_hard_retenues, liste_hard_touchee_par_le_domaine_parent).

      clean : aucune warninglist ;
      hard  : au moins une liste benigne avec une correspondance pertinente -> IoC exclu ;
      soft  : toute autre correspondance -> IoC garde avec la valeur "misp_wl".

    Pour un domaine, une liste "hard" n'exclut que sur correspondance EXACTE. Les warninglists de type
    "hostname" correspondent aussi aux sous-domaines : phishing.blogspot.com correspond a "Top 10K
    Tranco" via blogspot.com. Exclure ces valeurs supprimerait des domaines malveillants heberges sur
    des plateformes populaires (constate au premier dry-run : 2 596 exclusions via Tranco 10K).
    """
    if not matches:
        return "clean", [], False
    hard_lists = [(name, matched) for name, matched in matches if any(p.search(name) for p in hard_patterns)]
    retained = sorted({name for name, matched in hard_lists
                       if kind != "domain" or str(matched).strip().rstrip(".").lower() == value})
    if retained:
        return "hard", retained, False
    return "soft", [], bool(hard_lists)


# --------------------------------------------------------------------------- ecriture

def render_cdb(entries):
    """Format texte CDB de Wazuh : cle:valeur. Une cle contenant ':' (IPv6) doit etre entre guillemets."""
    lines = []
    for key in sorted(entries):
        rendered_key = f'"{key}"' if ":" in key else key
        lines.append(f"{rendered_key}:{entries[key]}")
    return "\n".join(lines) + ("\n" if lines else "")


def count_entries(path):
    if not path.exists():
        return 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        return sum(1 for line in handle if line.strip())


def atomic_write(path, data, mode, group=None):
    """Ecriture atomique (fichier temporaire + rename) : aucun lecteur ne voit un fichier a moitie ecrit."""
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        if group:
            try:
                shutil.chown(tmp_name, group=group)
            except (LookupError, PermissionError):
                log.warning("impossible d'attribuer le groupe %s a %s", group, path)
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def write_if_changed(path, content):
    """Ecrit une liste CDB seulement si son contenu change (evite un redemarrage inutile de Wazuh)."""
    data = content.encode("utf-8")
    if path.exists() and hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(data).digest():
        return False
    atomic_write(path, data, mode=0o660, group="wazuh")    # wazuh-analysisd lit via le groupe wazuh
    return True


def write_audit(path, rows):
    """Une ligne par IoC exclu ou reclasse : chaque decision de la politique est verifiable."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["liste_cdb", "valeur", "decision", "warninglists"])
        writer.writerows(sorted(rows))
    os.chmod(tmp_name, 0o640)
    os.replace(tmp_name, path)


def restart_manager():
    """Valide la configuration avant de redemarrer : une erreur ne doit jamais arreter le SIEM."""
    check = subprocess.run(["/var/ossec/bin/wazuh-analysisd", "-t"], capture_output=True, text=True)
    if check.returncode != 0:
        raise RuntimeError(f"configuration Wazuh invalide, redemarrage annule : {check.stderr.strip()}")
    subprocess.run(["systemctl", "restart", "wazuh-manager"], check=True)


# --------------------------------------------------------------------------- programme principal

def parse_args():
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Exporte les IoC MISP (to_ids) vers des listes CDB Wazuh.")
    parser.add_argument("--url", default=os.environ.get("MISP_URL", "https://192.168.11.50:8443"))
    parser.add_argument("--key-file", default="/root/.misp2wazuh.key")
    parser.add_argument("--ca-cert", default="/home/vboxuser/misp-docker/ssl/cert.pem")
    parser.add_argument("--tiers", default=str(here / "warninglist_tiers.yml"))
    parser.add_argument("--lists-dir", default="/var/ossec/etc/lists")
    parser.add_argument("--metrics-file", default="/var/log/misp2wazuh/export_metrics.json")
    parser.add_argument("--audit-file", default="/var/log/misp2wazuh/warninglist_audit.csv")
    parser.add_argument("--cache-file", default="/var/lib/misp2wazuh/warninglist_cache.json")
    parser.add_argument("--no-cache", action="store_true", help="reverifie toutes les valeurs (lent)")
    parser.add_argument("--remote-hash-check", action="store_true",
                        help="verifie aussi les hashes via l'API au lieu de localement (lent)")
    parser.add_argument("--page-size", type=int, default=5000)
    parser.add_argument("--batch-size", type=int, default=2000,
                        help="valeurs par appel checkValue (cout fixe ~15 s par appel cote MISP : gros lots plus efficaces)")
    parser.add_argument("--wl-timeout", type=int, default=300, help="delai max (s) d'un appel checkValue")
    parser.add_argument("--max-wait", type=int, default=900,
                        help="attente max (s) du retour de MISP apres une coupure avant abandon")
    parser.add_argument("--retries", type=int, default=5)
    parser.add_argument("--max-drop", type=float, default=0.5,
                        help="baisse maximale toleree par liste (0.5 = refuse si une liste perd plus de 50%%)")
    parser.add_argument("--force", action="store_true", help="ignore le garde-fou --max-drop")
    parser.add_argument("--dry-run", action="store_true",
                        help="n'ecrit aucune liste CDB (metriques, audit et cache sont tout de meme ecrits)")
    parser.add_argument("--restart-manager", action="store_true",
                        help="redemarre wazuh-manager si au moins une liste a change")
    parser.add_argument("--log-format", choices=("text", "json"), default="text")
    return parser.parse_args()


def run(args):
    started = time.monotonic()
    hard_patterns = load_hard_patterns(args.tiers)
    api_key = read_api_key(args.key_file)
    session = build_session(api_key, args.ca_cert, args.retries)
    wl_session = build_session(api_key, args.ca_cert, args.retries, retry_slow_responses=False)
    base_url = args.url.rstrip("/")

    # 1-2. Recuperation et normalisation -------------------------------------------------
    candidates = {kind: {} for kind in LIST_NAMES}     # kind -> {cle CDB: valeur verifiee en warninglist}
    rejected = Counter()
    attributes_seen = 0
    for attribute in fetch_attributes(session, base_url, args.page_size):
        attributes_seen += 1
        parts = str(attribute.get("value", "")).split("|")
        for index, kind in TYPE_MAP.get(attribute.get("type"), []):
            if index >= len(parts):
                rejected["valeur_composite_incomplete"] += 1
                continue
            keys, check_value, reason = NORMALIZERS[kind](parts[index])
            if reason:
                rejected[reason] += 1
                continue
            for key in keys:
                candidates[kind][key] = check_value

    # 3. Warninglists ---------------------------------------------------------------------------
    wl_index = fetch_warninglist_index(session, base_url)
    local_hashes = None if args.remote_hash_check else load_local_hash_lists(session, base_url, wl_index)
    hash_values = {v for kind in HASH_KINDS for v in candidates[kind].values()}
    api_values = {v for kind in ("ip", "domain") for v in candidates[kind].values()}
    if local_hashes is None:
        api_values |= hash_values

    cache = WarninglistCache(None if args.no_cache else args.cache_file, warninglists_fingerprint(wl_index))
    log.info("cache warninglists : %s (%d valeurs)", cache.status, len(cache.entries),
             extra=ctx("warninglist_cache", status=cache.status, entries=len(cache.entries)))
    matches, unchecked, wl_stats = check_warninglists(wl_session, base_url, api_values, cache, args.batch_size,
                                                      args.wl_timeout, args.max_wait)
    if local_hashes is not None:
        for value in hash_values:
            if value in local_hashes:
                matches[value] = local_hashes[value]
    wl_stats["hashes_verifies_localement"] = len(hash_values) if local_hashes is not None else 0

    # 4. Politique a deux niveaux -----------------------------------------------------------
    final = {kind: {} for kind in LIST_NAMES}
    per_list, audit_rows = {}, []
    hard_by_list, soft_by_list = Counter(), Counter()
    for kind, entries in candidates.items():
        stats = Counter()
        for key, check_value in entries.items():
            value_matches = matches.get(check_value, [])
            if check_value in unchecked:
                # Statut inconnu : on garde l'IoC (detection) mais au niveau d'alerte reduit (bruit).
                tier, retained, parent_only = "soft", [], False
                stats["non_verifies"] += 1
            else:
                tier, retained, parent_only = classify(check_value, value_matches, hard_patterns, kind)
            stats[tier] += 1
            if tier == "hard":
                hard_by_list.update(retained)
                audit_rows.append((LIST_NAMES[kind], key, "exclu", "; ".join(retained)))
                continue
            if tier == "soft":
                soft_by_list.update({name for name, _ in value_matches})
            if parent_only:
                stats["sous_domaines_gardes"] += 1
                audit_rows.append((LIST_NAMES[kind], key, "garde_misp_wl_sous_domaine",
                                   "; ".join(f"{n} [{m}]" for n, m in value_matches
                                             if any(p.search(n) for p in hard_patterns))))
            final[kind][key] = CDB_VALUE_SHARED if tier == "soft" else CDB_VALUE_CLEAN
        per_list[LIST_NAMES[kind]] = {
            "candidats": len(entries),
            "exclus_hard": stats["hard"],
            "gardes_soft": stats["soft"],
            "gardes_clean": stats["clean"],
            "dont_sous_domaines_gardes": stats["sous_domaines_gardes"],
            "dont_non_verifies": stats["non_verifies"],
            "ecrits": len(final[kind]),
        }

    # 5. Garde-fou anti-vidage ---------------------------------------------------------------
    lists_dir = Path(args.lists_dir)
    blocked = []
    for kind, entries in final.items():
        previous = count_entries(lists_dir / LIST_NAMES[kind])
        per_list[LIST_NAMES[kind]]["precedent"] = previous
        if previous and len(entries) < previous * (1 - args.max_drop):
            blocked.append(f"{LIST_NAMES[kind]} : {previous} -> {len(entries)}")

    # 6. Ecriture -------------------------------------------------------------------------------
    changed = []
    if blocked and not args.force:
        log.error("garde-fou declenche, aucune liste ecrite (utiliser --force si la baisse est voulue) : %s",
                  "; ".join(blocked), extra=ctx("guard_triggered", lists=blocked))
    elif not args.dry_run:
        lists_dir.mkdir(parents=True, exist_ok=True)
        for kind, entries in final.items():
            if write_if_changed(lists_dir / LIST_NAMES[kind], render_cdb(entries)):
                changed.append(LIST_NAMES[kind])

    # 7. Metriques et audit (aussi en dry-run) -----------------------------------------------------
    metrics = {
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duree_s": round(time.monotonic() - started, 1),
        "dry_run": args.dry_run,
        "attributs_misp": attributes_seen,
        "rejets_normalisation": dict(rejected),
        "warninglists": {**wl_stats, "valeurs_touchees": len(matches)},
        "listes": per_list,
        "top_warninglists_hard": dict(hard_by_list.most_common(15)),
        "top_warninglists_soft": dict(soft_by_list.most_common(15)),
        "listes_modifiees": changed,
        "garde_fou": blocked,
    }
    metrics_path = Path(args.metrics_file)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_audit(Path(args.audit_file), audit_rows)
    print(json.dumps(metrics, indent=2, ensure_ascii=False))

    if blocked and not args.force:
        return 2
    if changed and args.restart_manager:
        log.info("listes modifiees %s : validation puis redemarrage de wazuh-manager", changed,
                 extra=ctx("manager_restart", lists=changed))
        restart_manager()
    return 0


def main():
    args = parse_args()
    setup_logging(args.log_format)
    try:
        return run(args)
    except KeyboardInterrupt:
        log.warning("interrompu : les verifications warninglists deja faites sont conservees dans le cache",
                    extra=ctx("interrupted"))
        return 130
    except requests.RequestException as exc:
        log.error("erreur d'acces a MISP : %s", exc, extra=ctx("misp_error"))
    except Exception as exc:  # noqa: BLE001 - on journalise toute erreur avant de sortir en code 1
        log.error("echec de l'export : %s", exc, extra=ctx("export_error"))
    return 1


if __name__ == "__main__":
    sys.exit(main())
