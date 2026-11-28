#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
export_misp_cdb.py - MISP2Wazuh, phase 1 : export des IoC MISP vers des listes CDB Wazuh.

Etapes :
  1. Recuperation paginee des attributs "to_ids" via l'API REST (/attributes/restSearch).
  2. Normalisation par liste cible : misp_ip, misp_domain, misp_md5, misp_sha1, misp_sha256.
  3. Verification des valeurs contre les warninglists MISP (/warninglists/checkValue, par lots).
  4. Politique a deux niveaux (warninglist_tiers.yml) :
       - correspondance avec une liste "hard" -> IoC EXCLU (certainement benin) ;
       - correspondance avec une autre liste  -> IoC GARDE, valeur CDB "misp_wl" (infra partagee) ;
       - aucune correspondance                -> IoC GARDE, valeur CDB "misp".
  5. Garde-fous : refus d'ecrire si une liste perd brutalement trop d'entrees (panne MISP, cle invalide...).
  6. Ecriture atomique de chaque liste, uniquement si son contenu a change.
  7. Metriques JSON de l'execution.

Usage :
  python3 export_misp_cdb.py --dry-run            # calcule les metriques, n'ecrit rien
  python3 export_misp_cdb.py                      # ecrit les listes si elles ont change
  python3 export_misp_cdb.py --restart-manager    # ... et redemarre wazuh-manager si necessaire

Codes de sortie : 0 = succes, 1 = erreur, 2 = garde-fou declenche (rien n'a ete ecrit).
"""

import argparse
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

__version__ = "1.0.0"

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


def build_session(api_key, ca_cert, retries):
    """Session HTTP avec verification TLS et reprises automatiques (backoff exponentiel)."""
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
        log.info("page %d : %d attributs", page, len(attributes),
                 extra={"ctx": {"event": "fetch_page", "page": page, "count": len(attributes)}})
        yield from attributes
        if len(attributes) < page_size:
            return
        page += 1


def check_warninglists(session, base_url, values, batch_size):
    """Renvoie {valeur: [noms des warninglists correspondantes]} pour les valeurs touchees."""
    hits = {}
    values = sorted(values)
    for start in range(0, len(values), batch_size):
        batch = values[start:start + batch_size]
        resp = session.post(f"{base_url}/warninglists/checkValue", json=batch, timeout=(10, 300))
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict):                 # MISP renvoie [] quand aucune valeur ne correspond
            for value, matches in data.items():
                if matches:
                    hits[value] = [m.get("name", "?") for m in matches]
        log.info("warninglists : %d/%d valeurs verifiees", min(start + batch_size, len(values)), len(values),
                 extra={"ctx": {"event": "warninglist_batch", "done": min(start + batch_size, len(values)),
                                "total": len(values)}})
    return hits


# --------------------------------------------------------------------------- politique

def load_hard_patterns(path):
    with open(path, encoding="utf-8") as handle:
        config = yaml.safe_load(handle) or {}
    patterns = config.get("hard_exclude") or []
    if not patterns:
        raise ValueError(f"aucun motif 'hard_exclude' dans {path}")
    return [re.compile(p, re.IGNORECASE) for p in patterns]


def classify(warninglist_names, hard_patterns):
    """clean = aucune warninglist ; hard = au moins une liste benigne ; soft = infra partagee."""
    if not warninglist_names:
        return "clean"
    if any(p.search(name) for name in warninglist_names for p in hard_patterns):
        return "hard"
    return "soft"


# --------------------------------------------------------------------------- ecriture CDB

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


def write_if_changed(path, content):
    """Ecriture atomique (fichier temporaire + rename) : Wazuh ne lit jamais une liste a moitie ecrite."""
    data = content.encode("utf-8")
    if path.exists() and hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(data).digest():
        return False
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o660)
        try:
            shutil.chown(tmp_name, group="wazuh")    # wazuh-analysisd lit les listes via le groupe wazuh
        except (LookupError, PermissionError):
            log.warning("impossible d'attribuer le groupe wazuh a %s", path)
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return True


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
    parser.add_argument("--page-size", type=int, default=5000)
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--retries", type=int, default=5)
    parser.add_argument("--max-drop", type=float, default=0.5,
                        help="baisse maximale toleree par liste (0.5 = refuse si une liste perd plus de 50%%)")
    parser.add_argument("--force", action="store_true", help="ignore le garde-fou --max-drop")
    parser.add_argument("--dry-run", action="store_true", help="calcule et affiche, n'ecrit aucune liste")
    parser.add_argument("--restart-manager", action="store_true",
                        help="redemarre wazuh-manager si au moins une liste a change")
    parser.add_argument("--log-format", choices=("text", "json"), default="text")
    return parser.parse_args()


def run(args):
    started = time.monotonic()
    hard_patterns = load_hard_patterns(args.tiers)
    session = build_session(read_api_key(args.key_file), args.ca_cert, args.retries)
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

    # 3. Warninglists (une seule fois par valeur, toutes listes confondues) ------------------
    values_to_check = {value for entries in candidates.values() for value in entries.values()}
    hits = check_warninglists(session, base_url, values_to_check, args.batch_size)

    # 4. Politique a deux niveaux -----------------------------------------------------------
    final = {kind: {} for kind in LIST_NAMES}
    per_list = {}
    hard_by_list, soft_by_list = Counter(), Counter()
    for kind, entries in candidates.items():
        stats = Counter()
        for key, check_value in entries.items():
            names = hits.get(check_value, [])
            tier = classify(names, hard_patterns)
            stats[tier] += 1
            if tier == "hard":
                # On ne compte que les listes "hard" responsables de l'exclusion.
                hard_by_list.update({n for n in names if any(p.search(n) for p in hard_patterns)})
                continue
            if tier == "soft":
                soft_by_list.update(set(names))
            final[kind][key] = CDB_VALUE_SHARED if tier == "soft" else CDB_VALUE_CLEAN
        per_list[LIST_NAMES[kind]] = {
            "candidats": len(entries),
            "exclus_hard": stats["hard"],
            "gardes_soft": stats["soft"],
            "gardes_clean": stats["clean"],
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
                  "; ".join(blocked), extra={"ctx": {"event": "guard_triggered", "lists": blocked}})
    elif not args.dry_run:
        lists_dir.mkdir(parents=True, exist_ok=True)
        for kind, entries in final.items():
            if write_if_changed(lists_dir / LIST_NAMES[kind], render_cdb(entries)):
                changed.append(LIST_NAMES[kind])

    # 7. Metriques --------------------------------------------------------------------------------
    metrics = {
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duree_s": round(time.monotonic() - started, 1),
        "dry_run": args.dry_run,
        "attributs_misp": attributes_seen,
        "valeurs_verifiees_warninglists": len(values_to_check),
        "valeurs_touchees_warninglists": len(hits),
        "rejets_normalisation": dict(rejected),
        "listes": per_list,
        "top_warninglists_hard": dict(hard_by_list.most_common(15)),
        "top_warninglists_soft": dict(soft_by_list.most_common(15)),
        "listes_modifiees": changed,
        "garde_fou": blocked,
    }
    if not args.dry_run:
        metrics_path = Path(args.metrics_file)
        metrics_path.parent.mkdir(parents=True, exist_ok=True)
        metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(metrics, indent=2, ensure_ascii=False))

    if blocked and not args.force:
        return 2
    if changed and args.restart_manager:
        log.info("listes modifiees %s : validation puis redemarrage de wazuh-manager", changed,
                 extra={"ctx": {"event": "manager_restart", "lists": changed}})
        restart_manager()
    return 0


def main():
    args = parse_args()
    setup_logging(args.log_format)
    try:
        return run(args)
    except requests.RequestException as exc:
        log.error("erreur d'acces a MISP : %s", exc, extra={"ctx": {"event": "misp_error"}})
    except Exception as exc:  # noqa: BLE001 - on journalise toute erreur avant de sortir en code 1
        log.error("echec de l'export : %s", exc, extra={"ctx": {"event": "export_error"}})
    return 1


if __name__ == "__main__":
    sys.exit(main())
