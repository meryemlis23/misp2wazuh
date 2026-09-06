#!/var/ossec/framework/python/bin/python3
"""
custom-misp.py — Intégration Wazuh -> MISP (enrichissement d'alertes).

Déclenché par le bloc <integration> de Wazuh. Reçoit une alerte JSON, extrait
l'IoC, interroge l'API MISP, calcule un score, et renvoie une alerte enrichie
sur le socket Wazuh.

  Wazuh -> custom-misp.py <alert_file> <api_key> <hook_url> ...

STATUT : squelette (Phase 1). Implémentation à compléter.
Aucun secret en dur : tout vient de l'environnement / des arguments Wazuh.
"""
from __future__ import annotations

# --- Codes de sortie (pour supervision) ---
ERR_NO_RESPONSE_MISP = 10
ERR_SOCKET_OPERATION = 11
ERR_INVALID_JSON = 12
ERR_BAD_ARGUMENTS = 13

# TODO Phase 1 :
#   [ ] Lecture config depuis l'environnement (.env) / args Wazuh
#   [ ] Parsing robuste de l'alerte JSON
#   [ ] Extraction des IoC (IP, domaine, hash, URL) selon la règle déclencheuse
#   [ ] Client MISP : timeout, verify cert, filtre to_ids
#   [ ] Retry avec backoff + file persistante si MISP est down
#   [ ] Cache des lookups récents (fichier ou Redis)
#   [ ] Scoring (to_ids, decay, confiance, warninglists) -> seuil
#   [ ] Écriture de l'alerte enrichie sur le socket Wazuh
#   [ ] Logging structuré (RotatingFileHandler)


def main() -> int:
    # TODO : implémentation Phase 1
    raise NotImplementedError("À implémenter en Phase 1")


if __name__ == "__main__":
    import sys
    sys.exit(main())
