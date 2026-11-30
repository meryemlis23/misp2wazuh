# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).

## [Non publié]

### Ajouté
- Tests automatisés (`tests/`) : normalisation, politique warninglists, format CDB, et scénarios
  complets contre un faux serveur MISP (cache, invalidation, coupure, valeur lente, garde-fou, dry-run).
- Intégration continue GitHub Actions (Python 3.10 et 3.12) : `pyflakes`, validation XML des règles, `pytest`.
- `requirements.txt`, `requirements-dev.txt`.
- Documentation de l'endpoint Windows (`sysmon/README.md`) et des décodeurs utilisés (`decoders/README.md`).

### Retiré
- Dossiers `shuffle-workflows/` et `cortex/` : hors périmètre de la version 1 (Wazuh + MISP + TheHive).

## [1.1.1] — 30/11/2026

### Corrigé
- Règles FIM 100204 / 100205 : noms de champs du décodeur FIM (`sha256`, `md5`, `file`) au lieu de
  `syscheck.sha256_after` / `syscheck.path`, qui n'existent que dans le JSON de l'alerte. Les règles
  ne pouvaient pas se déclencher ; détecté par le [test de bout en bout](docs/test-bout-en-bout.md).

### Modifié
- `export_misp_cdb.py` : valeurs par défaut issues des mesures, `--batch-size 2000`, `--wl-timeout 300`
  (~15 s de coût fixe par appel `checkValue`).

### Ajouté
- Export horaire par timer systemd (`deploy/systemd/`).
- Procédure de test de bout en bout ; alerte 100204 validée sur le lab.

## [1.1.0] — 29/11/2026

### Corrigé
- Un domaine n'est exclu par une warninglist « hard » que sur correspondance **exacte**
  ([ADR 0002](docs/adr/0002-correspondance-exacte-domaines.md)) : 17 283 sous-domaines malveillants
  hébergés sur des plateformes populaires étaient exclus à tort.

### Ajouté
- Cache persistant des warninglists, invalidé par une empreinte des listes (1 h 30 → 4 s).
- Reprise après coupure : attente du retour de MISP puis renvoi du même lot ; découpage d'un lot
  seulement si MISP répond mais que le lot échoue.
- Vérification locale des hashes contre les warninglists de hashes.
- Métriques JSON et fichier d'audit CSV à chaque exécution, y compris en `--dry-run`.

## [1.0.0] — 28/11/2026

### Ajouté
- `export_misp_cdb.py` : export des IoC MISP `to_ids` vers 5 listes CDB Wazuh (IP, domaines, MD5,
  SHA1, SHA256), normalisation, politique warninglists à deux niveaux
  ([ADR 0001](docs/adr/0001-warninglists-deux-niveaux.md)), garde-fou anti-vidage, écriture atomique,
  validation de la configuration avant redémarrage de Wazuh, logs JSON.
- Règles Wazuh 100200–100205 (Sysmon EID 3 et 22, FIM).
