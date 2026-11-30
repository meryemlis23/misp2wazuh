# État d'avancement

*Dernière mise à jour : 30/11/2026 (après-midi)*

| Phase | État |
|---|---|
| 0. Infrastructure (Wazuh, MISP, endpoints) | ✅ Wazuh, MISP, endpoint Linux, endpoint Windows + Sysmon (30/11) |
| 1. Détection : export MISP → listes CDB → règles Wazuh | ✅ Déployée sur le lab (391 925 IoC, règles 100200–100205) ; validée de bout en bout sur la FIM Linux (30/11) |
| 2. Enrichissement (`custom-misp.py` : scoring, MITRE, decay) | Données analysées, code à écrire |
| 3. Création de cas dans TheHive | Pas commencé |
| 4. Boucle de retour vers MISP (sightings) | Prérequis prêt (compte API avec `perm_sighting`) |

Périmètre de la version 1 : **Wazuh + MISP + TheHive**. Shuffle et Cortex sont retirés de cette
version (ressources du lab, et ils n'apportent rien aux différenciateurs du projet). Une
**version 2 avec QRadar** est prévue : la récupération MISP et la politique warninglists sont
indépendantes de la sortie, QRadar se brancherait comme une seconde sortie (reference sets /
reference maps).

## Infrastructure

| Composant | Version | Adresse | État |
|---|---|---|---|
| Wazuh (all-in-one) | 4.8.2 | `https://192.168.11.50` | ✅ manager, indexer, dashboard, Filebeat ; listes MISP et règles chargées |
| Agent Linux osboxes (ID 004) | 4.7.3 | 192.168.11.100 | ✅ actif, alertes remontées |
| MISP (misp-docker) | 2.5.46 | `https://192.168.11.50:8443` | ✅ 419 813 attributs, 3 feeds, 225 warninglists |
| Export MISP → CDB | 1.1.0 (dépôt : 1.1.1) | `/opt/misp2wazuh/` | ✅ cache rempli (298 972 valeurs) |
| Agent Windows + Sysmon | 4.8.2 | DHCP | ✅ installés le 30/11 ; remontée des EID 3 et 22 à vérifier |

## Décisions de conception

1. **Listes CDB pour la détection de masse** — ~390 000 IoC : pas d'appel API par événement.
2. **Warninglists à deux niveaux** — [ADR 0001](adr/0001-warninglists-deux-niveaux.md).
3. **Correspondance exacte pour exclure un domaine** — [ADR 0002](adr/0002-correspondance-exacte-domaines.md).
4. **Mapping MITRE en deux temps** — galaxie `mitre-attack-pattern` quand elle existe (≈ 1 événement
   sur 7), sinon technique déduite du contexte de l'alerte (ex. connexion vers un C2 → T1071).
5. **Decay** — pondération du score par l'âge des IoC (certains datent de 2015).
6. **Moindre privilège et TLS vérifié** — compte d'intégration dédié sans droits de sync ;
   validation du certificat MISP au lieu de `verify=False`.
7. **Robustesse et mesurabilité de l'export** — cache invalidé par empreinte, reprise après coupure,
   garde-fou anti-vidage, écriture atomique, validation avant redémarrage, métriques et audit.

## Reste à faire

**Phase 1**
- [x] Tests automatisés + intégration continue (GitHub Actions)
- [x] Dry-run sur le lab, correction (v1.1), export réel
- [x] Listes dans `ossec.conf`, règles installées, manager redémarré
- [x] Test de bout en bout : alerte 100204 sur osboxes (IoC de test, événement MISP n° 1836) — 30/11, après correction des noms de champs FIM
- [x] Planification horaire (timer systemd, [`deploy/systemd/`](../deploy/systemd/)) — 30/11
- [x] Valeurs `--batch-size 2000 --wl-timeout 300` appliquées sur le lab via le service systemd (script déployé : v1.1.0)

**Infrastructure**
- [x] Agent Windows 4.8.2 + Sysmon (30/11)
- [ ] Vérifier la remontée des événements Sysmon 3 et 22, puis tests de bout en bout 100200–100203
- [ ] Supprimer les agents fantômes
- [ ] Passer osboxes en UTC
- [ ] Confirmer `TimeoutStartSec=300` sur wazuh-indexer
- [ ] Vérifier que `decoder_order_size=1024` supprime les erreurs « Too many fields for JSON decoder »

**Phases 2 à 4**
- [ ] `custom-misp.py` (enrichissement : score, decay, MITRE)
- [ ] Wazuh → TheHive (alertes au-dessus d'un seuil de score)
- [ ] Sightings TheHive → MISP
- [ ] Démo depuis la VM Kali, tableau de bord, README final

Journaux : [28/11](journal/2026-11-28-remise-en-route-du-lab.md) ·
[29/11](journal/2026-11-29-export-et-integration-wazuh.md).
