# Règles Wazuh custom

[`misp2wazuh_rules.xml`](misp2wazuh_rules.xml) — à installer dans `/var/ossec/etc/rules/`
(`wazuh:wazuh`, mode 660). Plage d'IDs réservée au projet : **100200–100299**.

| ID | Niveau | Déclencheur (règle parente) | Correspondance | MITRE (contexte) |
|---|---|---|---|---|
| 100200 | 12 | Sysmon EID 3, connexion réseau (61605) | `win.eventdata.destinationIp` dans `misp_ip`, valeur `misp` | T1071 |
| 100201 | 7 | Sysmon EID 3 (61605) | idem, valeur `misp_wl` (infrastructure partagée) | T1071 |
| 100202 | 12 | Sysmon EID 22, requête DNS (61650) | `win.eventdata.queryName` dans `misp_domain`, valeur `misp` | T1071.004 |
| 100203 | 7 | Sysmon EID 22 (61650) | idem, valeur `misp_wl` | T1071.004 |
| 100204 | 12 | FIM, fichier modifié/ajouté (550, 554) | `sha256` dans `misp_sha256` | T1105 |
| 100205 | 12 | FIM (550, 554) | `md5` dans `misp_md5` | T1105 |

Les règles parentes ont été vérifiées dans le ruleset officiel de Wazuh 4.8.2.
Le mapping MITRE décrit le comportement observé sur l'endpoint ; la technique précise de l'IoC
(galaxie MISP) sera ajoutée par l'enrichissement (`scripts/custom-misp.py`).

Installation et validation : [`docs/installation-phase1.md`](../docs/installation-phase1.md).
Toujours lancer `/var/ossec/bin/wazuh-analysisd -t` avant de redémarrer le manager.

> **Noms des champs FIM** : pendant l'évaluation des règles, le décodeur FIM de Wazuh expose les
> champs sous les noms `file`, `md5`, `sha1`, `sha256` (voir `src/analysisd/decoders/syscheck.c`).
> Les noms `syscheck.path` et `syscheck.sha256_after` n'existent que dans le JSON de l'alerte finale :
> une règle `<list field="syscheck.sha256_after">` ne correspond jamais (erreur corrigée le 30/11/2026,
> détectée par le test de bout en bout).
