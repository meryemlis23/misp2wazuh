# Endpoint Windows : agent Wazuh + Sysmon

Installés sur le lab le 30/11/2026. Ils alimentent les règles réseau du projet :

| Événement Sysmon | Règle parente Wazuh | Règles MISP2Wazuh |
|---|---|---|
| EID 3 — connexion réseau | 61605 | 100200 (niveau 12), 100201 (niveau 7, infrastructure partagée) |
| EID 22 — requête DNS | 61650 | 100202 (niveau 12), 100203 (niveau 7) |

## Agent Wazuh

- Version **4.8.2** : la version de l'agent ne doit pas dépasser celle du manager (une 4.14.1 a
  été refusée par le manager 4.8.2).
- Par défaut, l'agent **ne lit pas** le journal Sysmon. Ajouter dans
  `C:\Program Files (x86)\ossec-agent\ossec.conf`, puis `Restart-Service WazuhSvc` :

```xml
<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
```

## Sysmon

- Configuration de base : [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
  (non redistribuée ici).
- Installation : `sysmon64.exe -accepteula -i sysmonconfig.xml`
- **Limite connue** : cette configuration ne journalise les connexions réseau (EID 3) que pour
  une liste de programmes et de ports. Une connexion vers une IP de MISP depuis un programme non
  listé ne produit pas d'événement, donc pas d'alerte 100200. À ajuster selon la couverture voulue.

## Vérifications (PowerShell administrateur)

```powershell
Get-Service Sysmon*, WazuhSvc | Select-Object Name, Status
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.conf" -Pattern "Sysmon"
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 500 |
  Group-Object Id | Select-Object Count, Name | Sort-Object Name   # EID 3 et 22 attendus
```

Tests de bout en bout des règles réseau : voir [`docs/test-bout-en-bout.md`](../docs/test-bout-en-bout.md).
