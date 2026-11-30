# Décodeurs Wazuh

La phase 1 n'a besoin d'**aucun décodeur custom** : les règles s'appuient sur les décodeurs natifs.

| Source | Décodeur natif | Champs utilisés par les règles |
|---|---|---|
| Sysmon (Windows, canal `Microsoft-Windows-Sysmon/Operational`) | `windows_eventchannel` (JSON) | `win.eventdata.destinationIp`, `win.eventdata.destinationPort`, `win.eventdata.queryName`, `win.eventdata.image` |
| FIM (syscheck) | décodeur FIM interne | `file`, `md5`, `sha1`, `sha256` |

Attention aux noms des champs FIM : pendant l'évaluation des règles, ce sont `file`, `md5`,
`sha256`… Les noms `syscheck.path` / `syscheck.sha256_after` n'existent que dans le JSON de
l'alerte finale (voir [`rules/README.md`](../rules/README.md)).

Ce dossier accueillera les décodeurs nécessaires aux phases suivantes, si une source de logs
non couverte par Wazuh est ajoutée.
