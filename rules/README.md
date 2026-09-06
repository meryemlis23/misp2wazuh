# Règles Wazuh custom

Règles déclenchant l'intégration MISP et levant les alertes enrichies.
À placer côté manager dans `/var/ossec/etc/rules/`.

- Règle de déclenchement (ex. Sysmon DNS query, ID 22)
- Règle "IoC found" avec sévérité graduée selon le score
