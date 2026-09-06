#!/usr/bin/env python3
"""
export_misp_cdb.py — Export filtré MISP -> Wazuh CDB lists.

Récupère les attributs MISP (filtrés to_ids + decay), les dé-duplique et génère
les fichiers CDB lists consommés par les règles Wazuh (matching de masse).

STATUT : squelette (Phase 4). À planifier après le pipeline temps réel.
"""
# TODO :
#   [ ] Requête MISP /attributes/restSearch (to_ids=1, type in [ip,domain,hash,url])
#   [ ] Application du decay score + seuil de confiance
#   [ ] Exclusion via warninglists
#   [ ] Génération des CDB lists au format Wazuh (key:value)
#   [ ] Rechargement Wazuh (ossec-analysisd)
