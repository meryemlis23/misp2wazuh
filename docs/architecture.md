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
4. **Shuffle (SOAR)** orchestre : reçoit l'alerte enrichie, applique la logique
   de réponse, crée un cas dans TheHive.
5. **Cortex** exécute ses analyzers sur les observables (MISP, VirusTotal…).
6. **TheHive** : l'analyste investigue le cas. Réponse active possible via Shuffle
   (blocage IP, notification).
7. **Boucle retour** : indicateur confirmé -> réinjecté dans MISP (dé-dup).

## Séparation des responsabilités

| Couche          | Composant         | Responsabilité                         |
|-----------------|-------------------|----------------------------------------|
| Détection       | Wazuh             | Télémétrie, règles, alertes            |
| Renseignement   | MISP              | IoC, feeds, warninglists, decay        |
| Matching masse  | Wazuh CDB lists   | Correspondance rapide déterministe     |
| Enrichissement  | custom-misp.py    | Contexte profond via API MISP          |
| Orchestration   | Shuffle           | Workflows, scoring, réponse active     |
| Investigation   | TheHive + Cortex  | Cas, observables, analyzers            |

## Principe directeur

**Séparer détection (rapide, déterministe) et enrichissement (coûteux,
contextuel).** Le matching de masse ne doit jamais dépendre de la disponibilité
de l'API MISP ; l'enrichissement, lui, peut être asynchrone et tolérant aux
pannes (file de retry).
