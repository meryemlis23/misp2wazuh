# Architecture

> Le diagramme visuel sera ajouté dans `docs/diagrams/`. Ci-dessous, le flux de
> données et la répartition des responsabilités.

## Flux de bout en bout

1. **Wazuh** détecte un événement endpoint (ex. requête DNS via Sysmon ID 22)
   contenant un IoC.
2. **Matching temps réel** :
   - *Voie rapide (CDB lists)* : l'événement est confronté aux CDB lists Wazuh
     alimentées par un export MISP filtré (`to_ids`, decay). Déterministe, sur le
     chemin critique.
   - *Voie enrichissement (script)* : après un match, `custom-misp.py` interroge
     l'API MISP pour le contexte profond (galaxies, ATT&CK, event lié, TLP).
3. **Scoring** : `to_ids`, decay, confiance de l'event, warninglists -> score de
   priorité. En dessous du seuil, on n'alerte pas.
4. **TheHive** : au-dessus du seuil, `custom-misp.py` crée une alerte TheHive avec
   ses observables ; l'analyste investigue le cas.
5. **Boucle retour** : à la clôture du cas, un sighting vrai / faux positif est
   envoyé à MISP et alimente le score des détections suivantes.

> Révision du 29/11/2026 : Shuffle (SOAR) et Cortex sont retirés de la version 1
> (ressources du lab, aucun apport aux différenciateurs du projet). Une version 2
> avec **QRadar** réutilisera l'export MISP et sa politique warninglists, avec une
> sortie vers les reference sets / reference maps QRadar.

## Séparation des responsabilités

| Couche          | Composant         | Responsabilité                         |
|-----------------|-------------------|----------------------------------------|
| Détection       | Wazuh             | Télémétrie, règles, alertes            |
| Renseignement   | MISP              | IoC, feeds, warninglists, decay        |
| Export          | export_misp_cdb.py | IoC `to_ids` → listes CDB, politique warninglists, cache, audit |
| Matching masse  | Wazuh CDB lists   | Correspondance rapide déterministe     |
| Enrichissement  | custom-misp.py    | Contexte profond via API MISP, score, MITRE |
| Investigation   | TheHive           | Cas, observables, clôture vrai/faux positif |

## Principe directeur

**Séparer détection (rapide, déterministe) et enrichissement (coûteux,
contextuel).** Le matching de masse ne doit jamais dépendre de la disponibilité
de l'API MISP ; l'enrichissement, lui, peut être asynchrone et tolérant aux
pannes (file de retry).
