# Feuille de route

## Phase 1 — Socle (détection + enrichissement)
- [ ] Wazuh all-in-one (manager + indexer + dashboard)
- [ ] MISP via Docker + feeds OSINT (abuse.ch, CIRCL), clé API
- [ ] 1 endpoint avec agent Wazuh + Sysmon (config SwiftOnSecurity)
- [ ] `custom-misp.py` : parse alerte -> extraction IoC -> lookup MISP -> alerte enrichie
- [ ] Bloc `<integration>` dans ossec.conf + règles custom "IoC found"
- [ ] Validation end-to-end (requête DNS vers un domaine ajouté dans MISP)

## Phase 2 — Orchestration (SOAR)
- [ ] Shuffle déployé (containers)
- [ ] Workflow : webhook Wazuh -> enrichissement MISP -> scoring -> action
- [ ] Réponse active (blocage IP via Wazuh Active Response, notification)
- [ ] Doc comparative : script Python vs SOAR visuel

## Phase 3 — Investigation
- [ ] TheHive 5 Community + Cortex
- [ ] Analyzer MISP dans Cortex
- [ ] Shuffle crée les cas dans TheHive avec observables

## Phase 4 — Cycle complet + mesures
- [ ] Boucle bidirectionnelle : nouvel IoC confirmé -> création/enrichissement event MISP (dé-dup)
- [ ] Warninglists MISP + allowlists internes (contrôle des faux positifs)
- [ ] CDB lists : ré-implémentation du matching de masse + comparaison perf
- [ ] Dashboard métriques : taux de match, FP avant/après, MTTD
