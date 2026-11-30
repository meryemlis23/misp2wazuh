"""
Tests de scripts/export_misp_cdb.py.

- Tests unitaires : normalisation, politique warninglists, format CDB.
- Tests d'integration : le script complet contre un faux MISP (tests/mock_misp.py),
  dans un dossier temporaire. Aucun MISP ni Wazuh reel n'est necessaire.

Lancer : python3 -m pytest -q
"""

import csv
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from mock_misp import API_KEY, MockMisp

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "export_misp_cdb.py"
TIERS = ROOT / "scripts" / "warninglist_tiers.yml"

spec = importlib.util.spec_from_file_location("export_misp_cdb", SCRIPT)
export = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export)


# --------------------------------------------------------------------------- unitaires

@pytest.mark.parametrize("raw, keys, reason", [
    ("162.243.103.246", ["162.243.103.246"], None),
    (" 45.33.12.0/24 ", ["45.33.12."], None),
    ("45.33.0.0/16", ["45.33."], None),
    ("45.33.13.0/30", ["45.33.13.0", "45.33.13.1", "45.33.13.2", "45.33.13.3"], None),
    ("10.1.2.3", [], "ip_non_routable"),
    ("5.0.0.0/8", [], "cidr_non_supporte"),
    ("pas-une-ip", [], "ip_invalide"),
])
def test_normalize_ip(raw, keys, reason):
    got_keys, _, got_reason = export.normalize_ip(raw)
    assert got_keys == keys and got_reason == reason


@pytest.mark.parametrize("raw, key", [
    ("Evil-Domain.COM.", "evil-domain.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("under_score.evil.net", "under_score.evil.net"),
    ("not a domain", None),
])
def test_normalize_domain(raw, key):
    keys, _, reason = export.normalize_domain(raw)
    assert (keys[0] if keys else None) == key and (reason is None) == (key is not None)


def test_normalize_hash():
    normalize = export.NORMALIZERS["sha256"]
    assert normalize("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")[0] == [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
    assert normalize("abc")[2] == "sha256_invalide"


HARD = export.load_hard_patterns(TIERS)


def test_classify_domain_exact_match_is_excluded():
    tier, lists, _ = export.classify("google.com", [("List of known google domains", "google.com")], HARD, "domain")
    assert tier == "hard" and lists == ["List of known google domains"]


def test_classify_subdomain_of_hard_list_is_kept():
    # ADR 0002 : un domaine heberge sur une plateforme populaire n'est pas exclu.
    matches = [("Top 10K most-used sites from Tranco", "blogspot.com")]
    assert export.classify("phishing-test.blogspot.com", matches, HARD, "domain") == ("soft", [], True)


def test_classify_ip_in_hard_list_is_excluded():
    tier, _, _ = export.classify("8.8.8.8", [("List of known IPv4 public DNS resolvers", "8.8.8.8/32")], HARD, "ip")
    assert tier == "hard"


def test_classify_cloud_ip_is_soft():
    # ADR 0001 : les plages cloud / VPS penalisent, elles n'excluent pas.
    matches = [("Specialized list of vpn-ipv4 addresses belonging to common VPN providers and datacenters",
                "50.16.0.0/14")]
    assert export.classify("50.16.16.211", matches, HARD, "ip")[0] == "soft"


def test_hard_patterns_do_not_catch_top_1m_lists():
    for name in ("Top 1,000,000 most-used sites from Tranco", "Top 20,000 domains from Cloudflare Radar",
                 "Top 1 000 000 websites from Cisco Umbrella"):
        assert not any(p.search(name) for p in HARD), name


def test_render_cdb_quotes_ipv6_keys():
    assert export.render_cdb({"2a01:4f8::1": "misp", "1.2.3.4": "misp_wl"}) == '1.2.3.4:misp_wl\n"2a01:4f8::1":misp\n'


# --------------------------------------------------------------------------- integration

def run_export(url, workdir, *extra):
    key_file = workdir / "key"
    key_file.write_text(API_KEY)
    cmd = [sys.executable, str(SCRIPT), "--url", url, "--key-file", str(key_file), "--ca-cert", str(key_file),
           "--tiers", str(TIERS), "--lists-dir", str(workdir / "lists"),
           "--metrics-file", str(workdir / "metrics.json"), "--audit-file", str(workdir / "audit.csv"),
           "--cache-file", str(workdir / "cache.json"), "--page-size", "10", "--wl-timeout", "1",
           "--max-wait", "60", "--retries", "1", *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    metrics = json.loads((workdir / "metrics.json").read_text()) if (workdir / "metrics.json").exists() else None
    return proc, metrics


def read_list(workdir, name):
    return dict(re.match(r'^"?(.+?)"?:(\w+)$', line).groups()
                for line in (workdir / "lists" / name).read_text().splitlines())


def test_full_export_applies_the_policy(tmp_path):
    with MockMisp() as misp:
        proc, metrics = run_export(misp.url, tmp_path)
    assert proc.returncode == 0, proc.stderr

    ips = read_list(tmp_path, "misp_ip")
    assert ips["162.243.103.246"] == "misp"
    assert ips["50.16.16.211"] == "misp_wl"            # cloud : garde, niveau reduit
    assert "8.8.8.8" not in ips                         # DNS public : exclu
    assert "10.1.2.3" not in ips                        # non routable
    assert ips["45.33.12."] == "misp" and ips["91.92.93.94"] == "misp"
    assert ips["2a01:4f8::1"] == "misp"
    assert '"2a01:4f8::1":misp' in (tmp_path / "lists" / "misp_ip").read_text()

    domains = read_list(tmp_path, "misp_domain")
    assert "google.com" not in domains                  # correspondance exacte : exclu
    assert domains["phishing-test.blogspot.com"] == "misp_wl"
    assert domains["www.google.com"] == "misp_wl"
    assert domains["evil.duckdns.org"] == "misp_wl"
    assert domains["evil-domain.com"] == "misp"

    assert read_list(tmp_path, "misp_sha256") == {}     # hash de fichier vide : exclu (verif. locale)
    assert read_list(tmp_path, "misp_md5") == {"0123456789abcdef0123456789abcdef": "misp"}

    assert metrics["warninglists"]["hashes_verifies_localement"] == 2
    assert misp.stats["view_calls"] == 1                # seule la liste de hashes activee est telechargee
    assert metrics["listes"]["misp_domain"]["dont_sous_domaines_gardes"] == 2
    assert metrics["rejets_normalisation"] == {"ip_non_routable": 1, "domaine_invalide": 1}

    with open(tmp_path / "audit.csv", newline="") as handle:
        decisions = {(row["valeur"], row["decision"]) for row in csv.DictReader(handle)}
    assert ("google.com", "exclu") in decisions
    assert ("phishing-test.blogspot.com", "garde_misp_wl_sous_domaine") in decisions


def test_cache_avoids_rechecking_and_is_invalidated(tmp_path):
    with MockMisp() as misp:
        run_export(misp.url, tmp_path)
        first_calls = misp.stats["check_values"]
        proc, metrics = run_export(misp.url, tmp_path)
    assert proc.returncode == 0
    assert metrics["warninglists"]["verifiees_ce_passage"] == 0
    assert metrics["warninglists"]["deja_en_cache"] == metrics["warninglists"]["valeurs_api"]
    assert misp.stats["check_values"] == first_calls     # aucun appel checkValue au 2e passage
    assert metrics["listes_modifiees"] == []             # rien ne change -> pas de reecriture

    with MockMisp(mode="wlchanged") as misp:             # une warninglist change de version
        proc, metrics = run_export(misp.url, tmp_path)
    assert metrics["warninglists"]["cache"] == "invalide_warninglists_modifiees"
    assert metrics["warninglists"]["verifiees_ce_passage"] == metrics["warninglists"]["valeurs_api"]


def test_outage_waits_for_misp_and_resends_the_batch(tmp_path):
    with MockMisp(mode="outage", outage_seconds=4) as misp:
        proc, metrics = run_export(misp.url, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert metrics["warninglists"]["attente_misp_s"] >= 10
    assert metrics["warninglists"]["non_verifiees"] == 0
    assert metrics["warninglists"]["lots_decoupes"] == 0  # coupure : on renvoie le lot, on ne le coupe pas


def test_slow_value_is_isolated_and_kept_at_reduced_level(tmp_path):
    with MockMisp(pathological=True, slow_seconds=2) as misp:
        proc, metrics = run_export(misp.url, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert metrics["warninglists"]["non_verifiees"] == 1
    assert metrics["warninglists"]["lots_decoupes"] > 0
    assert read_list(tmp_path, "misp_domain")["patho.example.org"] == "misp_wl"


def test_guard_refuses_to_wipe_the_lists(tmp_path):
    with MockMisp() as misp:
        run_export(misp.url, tmp_path)
    before = (tmp_path / "lists" / "misp_domain").read_text()
    with MockMisp(mode="empty") as misp:                 # panne : MISP renvoie 0 attribut
        proc, metrics = run_export(misp.url, tmp_path)
    assert proc.returncode == 2
    assert metrics["garde_fou"]
    assert (tmp_path / "lists" / "misp_domain").read_text() == before


def test_dry_run_writes_no_list_but_keeps_metrics(tmp_path):
    with MockMisp() as misp:
        proc, metrics = run_export(misp.url, tmp_path, "--dry-run")
    assert proc.returncode == 0
    assert not (tmp_path / "lists").exists()
    assert metrics["dry_run"] is True and (tmp_path / "audit.csv").exists()
