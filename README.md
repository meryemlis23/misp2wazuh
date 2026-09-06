# MISP2Wazuh — Enrichissement automatique des alertes Wazuh par threat intelligence

> Pipeline SOC open-source qui corrèle en temps réel la télémétrie Wazuh avec le
> renseignement sur les menaces de MISP, orchestré par Shuffle (SOAR) et exploité
> dans TheHive/Cortex pour l'investigation.

![Status](https://img.shields.io/badge/status-en%20construction-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

---

## 🎯 Objectif

Quand Wazuh détecte un événement contenant un indicateur de compromission (IP,
domaine, hash, URL), le pipeline le confronte automatiquement à MISP. En cas de
correspondance, une alerte **enrichie et scorée** est générée avec le contexte
menace (type, catégorie, event MISP, technique MITRE ATT&CK), puis transformée en
cas exploitable pour l'analyste.

Projet de montée en compétence : SIEM, pipelines de threat intelligence et
outillage SOC, avec une approche d'ingénierie (robustesse, scoring, mesurabilité)
plutôt qu'un simple appel d'API.

## 🧱 Stack

| Brique            | Rôle                                    |
|-------------------|-----------------------------------------|
| **Wazuh**         | Détection / SIEM-XDR                     |
| **MISP**          | Renseignement / gestion des IoC         |
| **Shuffle**       | Orchestration / automatisation (SOAR)   |
| **TheHive + Cortex** | Case management / investigation      |
| **Sysmon**        | Télémétrie endpoint (ex. DNS, ID 22)    |

## ✨ Ce qui distingue ce projet

- **Architecture hybride** : CDB lists pour le matching de masse temps réel +
  script d'intégration pour l'enrichissement contextuel profond.
- **Scoring des IoC** : exploitation de `to_ids`, decay MISP, confiance, TLP et
  warninglists — pas un simple booléen match/no-match.
- **Mapping MITRE ATT&CK** et enrichissement structuré, actionnable en L1.
- **Robustesse d'ingénierie** : retry avec backoff, file persistante si MISP est
  down, cache de lookups, logging structuré, healthcheck.
- **Boucle bidirectionnelle** : les nouveaux indicateurs confirmés réalimentent MISP.
- **Mesurabilité** : taux de match, faux positifs avant/après warninglists, MTTD.

## 🗂️ Structure du dépôt

```
misp2wazuh/
├── docs/                 # Architecture, feuille de route, diagrammes
├── scripts/              # custom-misp.py (intégration temps réel)
├── rules/                # Règles Wazuh custom
├── decoders/             # Décodeurs Wazuh custom
├── cdb/                  # Export MISP -> CDB lists (matching de masse)
├── shuffle-workflows/    # Workflows Shuffle exportés (JSON)
├── cortex/               # Config analyzers Cortex
├── sysmon/               # Config Sysmon de référence
├── data/samples/         # Jeux d'IoC SYNTHÉTIQUES (aucun feed sous licence)
└── metrics/              # Dashboards & mesures
```

## 🚀 Feuille de route

Voir [`docs/roadmap.md`](docs/roadmap.md). En résumé :

1. **Phase 1 — Socle** : Wazuh + MISP + endpoint, enrichissement via `custom-misp.py`
2. **Phase 2 — Orchestration** : Shuffle (SOAR) + réponse active
3. **Phase 3 — Investigation** : TheHive 5 Community + Cortex
4. **Phase 4 — Cycle complet** : boucle bidirectionnelle vers MISP + métriques

## ⚙️ Installation

Instructions par phase dans [`docs/`](docs/). Prérequis : hôte de virtualisation,
Docker, ~32 Go de RAM pour la stack complète (déployable par phases).

## 🔐 Sécurité — à lire avant tout commit

- **Aucun secret dans le code** : clé API MISP, tokens Shuffle/TheHive/Cortex,
  mots de passe, IP réelles d'infra. Tout passe par `.env` (jamais committé).
- Copier `.env.example` → `.env` et remplir localement.
- Un secret committé par erreur : le supprimer **ne suffit pas** — réécrire
  l'historique (`git filter-repo` / BFG) **et révoquer la clé**.
- Ne pas redistribuer d'IoC bruts issus de feeds sous licence (abuse.ch, CIRCL…).
  Utiliser les jeux synthétiques de `data/samples/`.

## ⚠️ Avertissement

Projet de laboratoire à but pédagogique. À déployer uniquement sur un réseau
isolé et sur des systèmes dont vous avez la pleine autorisation.

## 📄 Licence

MIT — voir [`LICENSE`](LICENSE).
