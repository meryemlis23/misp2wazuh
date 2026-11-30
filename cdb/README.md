# Listes CDB

Les listes CDB ne sont **pas versionnées** : elles sont générées sur le manager Wazuh par
[`scripts/export_misp_cdb.py`](../scripts/export_misp_cdb.py) dans `/var/ossec/etc/lists/`
(~390 000 entrées, issues de feeds tiers dont les conditions de redistribution varient).

| Liste | Contenu | Valeur CDB |
|---|---|---|
| `misp_ip` | IP et préfixes `/16`, `/24` (format `1.2.3.`) | `misp` ou `misp_wl` |
| `misp_domain` | Domaines et hostnames (minuscules, IDNA) | `misp` ou `misp_wl` |
| `misp_md5`, `misp_sha1`, `misp_sha256` | Hashes (minuscules) | `misp` ou `misp_wl` |

`misp` : aucune warninglist ; `misp_wl` : infrastructure partagée (cloud, VPS, DNS dynamique,
sous-domaine d'une plateforme populaire…). Voir les ADR [0001](../docs/adr/0001-warninglists-deux-niveaux.md)
et [0002](../docs/adr/0002-correspondance-exacte-domaines.md).

Le squelette `export_misp_cdb.py` qui se trouvait ici a été remplacé par la version complète
dans `scripts/`.
