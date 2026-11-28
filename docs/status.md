# État d'avancement

*Dernière mise à jour : 28/11/2026*

| Phase | État |
|---|---|
| 0. Infrastructure (Wazuh, MISP, endpoints) | ~80 % — Wazuh et MISP opérationnels ; agent Windows + Sysmon à faire |
| 1. Export MISP → listes CDB | Code écrit (`scripts/export_misp_cdb.py`), premier test sur le lab à faire |
| 2. Enrichissement (`custom-misp.py` : scoring, MITRE, decay) | Données analysées, code à écrire |
| 3. SOAR (Shuffle, TheHive, Cortex) | Pas commencé |
| 4. Boucle de retour vers MISP (sightings) | Prérequis prêt (compte API avec `perm_sighting`) |

## Infrastructure

| Composant | Version | Adresse | État |
|---|---|---|---|
| Wazuh (all-in-one) | 4.8.2 | `https://192.168.11.50` | ✅ manager, indexer, dashboard, Filebeat |
| Agent Linux osboxes (ID 004) | 4.7.3 | 192.168.11.100 | ✅ actif, alertes remontées |
| MISP (misp-docker) | 2.5.46 | `https://192.168.11.50:8443` | ✅ workers OK, 3 feeds, 225 warninglists |
| Agent Windows + Sysmon | — | — | ⏳ à installer (agent 4.8.2, la 4.14.1 est refusée par le manager) |

## Décisions de conception

1. **Listes CDB pour la détection de masse** — 15 845 IPs à comparer : pas d'appel API par événement.
2. **Warninglists à deux niveaux** — [ADR 0001](adr/0001-warninglists-deux-niveaux.md).
3. **Mapping MITRE en deux temps** — galaxie `mitre-attack-pattern` quand elle existe (≈ 1 événement
   sur 7), sinon technique déduite du contexte de l'alerte (ex. connexion vers un C2 → T1071).
4. **Decay** — pondération du score par l'âge des IoC (certains datent de 2015).
5. **Moindre privilège et TLS vérifié** — compte d'intégration dédié sans droits de sync ;
   validation du certificat MISP au lieu de `verify=False`.

## Reste à faire

**Infrastructure**
- [ ] Agent Windows 4.8.2 + Sysmon
- [ ] Supprimer les agents fantômes
- [ ] Passer osboxes en UTC
- [ ] Confirmer `TimeoutStartSec=300` sur wazuh-indexer

**Pipeline**
- [ ] `export_misp_cdb.py` : dry-run sur le lab, export réel, listes dans `ossec.conf`, règles, planification
- [ ] Test de bout en bout (IoC de test contrôlé)
- [ ] `custom-misp.py` (enrichissement)
- [ ] Shuffle / TheHive / Cortex
- [ ] Sightings vers MISP

Journal détaillé : [`journal/2026-11-28-remise-en-route-du-lab.md`](journal/2026-11-28-remise-en-route-du-lab.md).
