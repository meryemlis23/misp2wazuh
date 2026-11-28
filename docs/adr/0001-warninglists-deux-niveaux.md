# ADR 0001 — Warninglists MISP : politique à deux niveaux

- **Statut** : accepté
- **Date** : 28/11/2026
- **Concerne** : `scripts/export_misp_cdb.py`, `scripts/warninglist_tiers.yml`, `rules/misp2wazuh_rules.xml`

## Contexte

Les warninglists MISP listent des valeurs connues pour produire des faux positifs (résolveurs DNS
publics, plages cloud, domaines populaires...). MISP propose de les appliquer globalement
(`enforceWarninglist`) : toute valeur présente dans une warninglist est retirée des exports.

Mesure sur le lab (15 845 IPs `ip-dst` marquées `to_ids`) :

| | IPs |
|---|---|
| Sans filtre | 15 845 |
| Avec `enforceWarninglist` | 9 436 |
| **Exclues** | **6 409 (40 %)** |

Listes responsables des exclusions (une IP peut toucher plusieurs listes) :

| Warninglist | IPs | Part des exclusions |
|---|---|---|
| VPN providers and datacenters | 6 195 | 97 % |
| Amazon AWS | 630 | 10 % |
| DigitalOcean | 607 | 9 % |
| Hetzner | 352 | 5 % |
| GoDaddy | 278 | 4 % |
| Leaseweb | 258 | 4 % |
| Vultr | 203 | 3 % |
| Microsoft Azure | 125 | 2 % |
| Alibaba Cloud | 104 | 2 % |
| GitHub | 99 | 2 % |

## Problème

Les exclusions sont presque entièrement dues aux hébergeurs cloud et VPS — exactement
l'infrastructure que les attaquants louent pour leurs serveurs C2. Un filtre global réduirait
les faux positifs au prix de **faux négatifs massifs** : 4 IoC réseau sur 10 disparaîtraient.

À l'inverse, ne pas filtrer du tout ferait entrer dans les listes de détection des valeurs
jamais exploitables (`8.8.8.8`, `10.0.0.1`, `google.com`, hash d'un fichier vide).

## Décision

1. **Niveau « hard » (exclusion)** : uniquement les listes certainement bénignes — adresses
   réservées (RFC 1918, 3849, 5735, 6598, 5771, 6761), résolveurs DNS publics, CRL/OCSP,
   top 10 000 domaines au maximum, domaines d'éditeurs (Google, Microsoft, Apple, Office 365),
   hashes de fichiers vides ou faux positifs connus. 36 listes sur 233.
2. **Niveau « soft » (pénalité)** : toute autre warninglist. L'IoC est **gardé** avec la valeur
   CDB `misp_wl` :
   - règle Wazuh de niveau 7 au lieu de 12 (`100201`, `100203`) ;
   - pénalité de score dans l'enrichissement (phase 2).
3. Les listes « hard » sont désignées par **expressions régulières sur leur nom**, dans
   `scripts/warninglist_tiers.yml`, et non par ID ou nom exact : ils changent entre versions de
   MISP (la liste VPN n'a pas le même nom en 2.5.46 et dans la version courante).
4. La politique est appliquée par le script d'export, pas par MISP (`enforceWarninglist: 0`).

## Conséquences

- Les C2 hébergés sur des VPS restent détectés ; l'analyste voit immédiatement (niveau 7, groupe
  `misp_shared_infra`) qu'il s'agit d'une infrastructure partagée, à confirmer.
- La politique est explicite, versionnée et ajustable sans toucher au code.
- Coût : un appel `checkValue` par lot de 1 000 valeurs à chaque export (quelques minutes pour
  ~20 000 valeurs) — acceptable pour un export horaire.
- À surveiller : les métriques `top_warninglists_hard` / `top_warninglists_soft` de chaque export
  (`/var/log/misp2wazuh/export_metrics.json`).
