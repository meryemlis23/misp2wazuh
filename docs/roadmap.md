# Feuille de route

*Révisée le 29/11/2026 : périmètre de la version 1 recentré sur Wazuh + MISP + TheHive ;
Shuffle et Cortex retirés ; QRadar prévu en version 2.*

## Phase 0 — Infrastructure
- [x] Wazuh all-in-one (manager + indexer + dashboard)
- [x] MISP via Docker + feeds OSINT (CIRCL, Botvrij.eu, abuse.ch Feodo), warninglists, compte API dédié
- [x] Endpoint Linux avec agent Wazuh
- [x] Endpoint Windows avec agent Wazuh 4.8.2 + Sysmon (30/11)

## Phase 1 — Détection de masse (listes CDB)
- [x] `export_misp_cdb.py` : export `to_ids`, normalisation, warninglists à deux niveaux, cache, reprise, audit, métriques
- [x] Listes CDB déclarées dans `ossec.conf` + règles 100200–100205
- [x] Validation de bout en bout sur la FIM Linux (alerte 100204, 30/11)
- [ ] Validation de bout en bout DNS et connexion réseau sur Windows (règles 100200–100203)
- [x] Planification horaire (timer systemd)
- [x] Tests automatisés (faux serveur MISP) + intégration continue

## Phase 2 — Enrichissement
- [ ] `custom-misp.py` déclenché par les alertes `misp_ioc` (bloc `<integration>`)
- [ ] Contexte MISP : événement, TLP, galaxies, âge, sightings
- [ ] Score : `to_ids`, decay, TLP, niveau warninglist, `threat_level`
- [ ] MITRE en deux temps (galaxie, sinon contexte)
- [ ] Alerte enrichie renvoyée à Wazuh, niveau selon le score

## Phase 3 — Investigation (TheHive)
- [ ] TheHive 5 sur une VM dédiée
- [ ] Wazuh → TheHive : alerte avec observables au-dessus d'un seuil de score

## Phase 4 — Boucle de retour + mesures
- [ ] Clôture d'un cas TheHive → sighting vrai / faux positif dans MISP
- [ ] Tableau de bord : alertes MISP par niveau, top IoC, temps d'enrichissement
- [ ] Démo depuis la VM Kali, README final

## Version 2 — QRadar
- [ ] Seconde sortie de l'export : reference sets / reference maps QRadar (`misp` / `misp_wl`)
- [ ] Règles QRadar équivalentes aux règles 100200–100205
