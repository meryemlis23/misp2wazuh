# MISP2Wazuh — Enrichissement automatique des alertes Wazuh par threat intelligence

> Pipeline SOC open-source qui confronte en temps réel la télémétrie Wazuh au
> renseignement sur les menaces de MISP, et transforme les détections en cas
> exploitables dans TheHive.

![Status](https://img.shields.io/badge/status-phase%201%20d%C3%A9ploy%C3%A9e-yellowgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

---

## 🎯 Objectif

Quand Wazuh détecte un événement contenant un indicateur de compromission (IP,
domaine, hash), le pipeline le confronte automatiquement à MISP. En cas de
correspondance, une alerte **enrichie et scorée** est générée avec le contexte
menace (type, catégorie, event MISP, technique MITRE ATT&CK), puis transformée en
cas exploitable pour l'analyste.

Projet de montée en compétence : SIEM, pipelines de threat intelligence et
outillage SOC, avec une approche d'ingénierie (robustesse, scoring, mesurabilité)
plutôt qu'un simple appel d'API.

## 📊 Où en est le projet

**Phase 1 (détection de masse) déployée sur le lab** — voir [`docs/status.md`](docs/status.md).

| Résultat mesuré | Valeur |
|---|---|
| IoC MISP chargés dans Wazuh (listes CDB) | **391 925** (IP, domaines, MD5, SHA1, SHA256) |
| IP exclues par un filtre warninglists global (natif MISP) | 40 % |
| IoC exclus par la politique à deux niveaux du projet | **60** (0,02 %) |
| Domaines malveillants sauvés par la correspondance exacte ([ADR 0002](docs/adr/0002-correspondance-exacte-domaines.md)) | **17 283** |
| Étape warninglists d'un export, cache rempli | 1 h 30 → **4 s** |

Détails : [`metrics/`](metrics/).

Test de bout en bout (30/11/2026) : un IoC de test créé dans MISP, exporté dans les listes CDB,
déclenche l'alerte 100204 (niveau 12) dès que le fichier correspondant apparaît sur un endpoint.

![Alerte 100204 dans le dashboard Wazuh](docs/screenshots/2026-11-30/02-dashboard-threat-hunting-alerte-100204.png)

## 🧱 Stack (version 1)

| Brique            | Rôle                                    |
|-------------------|-----------------------------------------|
| **Wazuh 4.8**     | Détection / SIEM-XDR                    |
| **MISP 2.5**      | Renseignement / gestion des IoC, warninglists |
| **TheHive 5**     | Case management / investigation         |
| **Sysmon**        | Télémétrie endpoint Windows (réseau ID 3, DNS ID 22) |

Shuffle et Cortex, prévus à l'origine, sont retirés de la version 1. Une **version 2
avec QRadar** réutilisera l'export MISP et sa politique warninglists.

## ✨ Ce qui distingue ce projet

- **Architecture hybride** : listes CDB pour le matching de masse temps réel +
  script d'intégration pour l'enrichissement contextuel profond.
- **Warninglists à deux niveaux, justifiées par la mesure** : exclusion des seules
  valeurs certainement bénignes, pénalité de score pour les infrastructures partagées
  (cloud, VPS) où sont hébergés la plupart des C2 ([ADR 0001](docs/adr/0001-warninglists-deux-niveaux.md)).
- **Scoring des IoC** : `to_ids`, decay, TLP, warninglists — pas un simple booléen
  match/no-match.
- **Mapping MITRE ATT&CK en deux temps** : galaxie MISP quand elle existe, sinon
  technique déduite du contexte de l'alerte.
- **Robustesse d'ingénierie** : cache invalidé par empreinte, reprise après coupure
  de MISP, garde-fou anti-vidage, écriture atomique, validation de la configuration
  avant redémarrage, logs structurés JSON.
- **Boucle bidirectionnelle** : les cas TheHive clôturés renvoient des sightings
  vrai / faux positif à MISP.
- **Mesurabilité** : métriques et audit de chaque décision à chaque export.

## 🗂️ Structure du dépôt

```
misp2wazuh/
├── docs/
│   ├── architecture.md, roadmap.md, status.md
│   ├── installation-phase1.md   # Déploiement de l'export et des règles
│   ├── test-bout-en-bout.md     # Procédure de validation avec un IoC de test
│   ├── adr/                     # Décisions d'architecture (ADR)
│   ├── journal/                 # Journal de bord des sessions de lab
│   └── screenshots/             # Captures (secrets masqués)
├── scripts/
│   ├── export_misp_cdb.py       # Export MISP -> listes CDB Wazuh
│   ├── warninglist_tiers.yml    # Politique warninglists à deux niveaux
│   └── custom-misp.py           # Enrichissement (phase 2, en cours)
├── rules/                       # Règles Wazuh 100200-100299
├── cdb/                         # Description des listes CDB (générées, non versionnées)
├── decoders/                    # Décodeurs Wazuh custom
├── sysmon/                      # Config Sysmon de référence
├── data/samples/                # Jeux d'IoC SYNTHÉTIQUES (aucun feed sous licence)
├── deploy/systemd/               # Service + timer de l'export horaire
├── metrics/                     # Mesures et données brutes
├── shuffle-workflows/, cortex/  # Hors périmètre de la version 1
```

## 🚀 Feuille de route

Voir [`docs/roadmap.md`](docs/roadmap.md). En résumé :

1. **Phase 1 — Détection de masse** : export MISP → listes CDB → règles Wazuh ✅ (validée de bout en bout sur la FIM Linux ; règles réseau à tester avec Windows + Sysmon)
2. **Phase 2 — Enrichissement** : `custom-misp.py` (score, decay, MITRE)
3. **Phase 3 — Investigation** : création d'alertes et de cas dans TheHive 5
4. **Phase 4 — Cycle complet** : sightings TheHive → MISP, tableau de bord, démo
5. **Version 2** : QRadar (reference sets / reference maps)

## ⚙️ Installation

Phase 1 : [`docs/installation-phase1.md`](docs/installation-phase1.md) ·
test de bout en bout : [`docs/test-bout-en-bout.md`](docs/test-bout-en-bout.md).
Prérequis : hôte de virtualisation, Docker, ~16 Go de RAM pour Wazuh + MISP
(TheHive sur une VM séparée).

Journal de bord : [28/11](docs/journal/2026-11-28-remise-en-route-du-lab.md) ·
[29/11](docs/journal/2026-11-29-export-et-integration-wazuh.md).
