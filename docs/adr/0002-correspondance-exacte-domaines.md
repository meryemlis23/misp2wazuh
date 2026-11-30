# ADR 0002 — Exclusion d'un domaine : correspondance exacte uniquement

- **Statut** : accepté
- **Date** : 29/11/2026
- **Complète** : [ADR 0001 — warninglists à deux niveaux](0001-warninglists-deux-niveaux.md)
- **Concerne** : `scripts/export_misp_cdb.py` (fonction `classify`, à partir de la v1.1.0)

## Contexte

Le premier dry-run de l'export (v1.0, 29/11 00h38) excluait **2 612 domaines** sur 50 156.
Deux listes « hard » de taille comparable donnaient des résultats incohérents :

| Warninglist « hard » | Type MISP | Domaines exclus |
|---|---|---|
| Top 10K most-used sites from Tranco | `hostname` | **2 596** |
| Top 10,000 domains from Cloudflare Radar | `string` | **11** |

Un facteur 236 entre deux listes de 10 000 domaines populaires ne s'explique que par leur type :

- `string` : correspondance **exacte** ;
- `hostname` : la valeur correspond aussi quand elle est un **sous-domaine** d'une entrée.

Vérification directe sur le lab :

```
POST /warninglists/checkValue ["phishing-test.blogspot.com"]
→ "Top 10K most-used sites from Tranco"      matched: "blogspot.com"
→ "List of known google domains"             matched: "blogspot.com"
```

Un domaine de phishing hébergé sur `blogspot.com` était donc **exclu de la détection**
parce que la plateforme qui l'héberge est populaire. Même effet pour `github.io`,
`herokuapp.com`, les services de DNS dynamique, etc. : des sous-domaines contrôlés par
l'attaquant devenaient des faux négatifs.

## Décision

Pour un **domaine**, une warninglist « hard » n'exclut l'IoC que si la valeur `matched`
renvoyée par MISP est **égale** à l'IoC (après normalisation : minuscules, sans point final).

- `google.com` dans « known google domains » → **exclu** (correspondance exacte) ;
- `phishing-test.blogspot.com` via `blogspot.com` → **gardé** avec la valeur CDB `misp_wl`
  (règle Wazuh de niveau 7) et tracé dans l'audit (`garde_misp_wl_sous_domaine`).

Les IP (correspondance par plage CIDR) et les hashes ne sont pas concernés.

Le cache des warninglists stocke désormais le couple `(liste, matched)` au lieu du seul nom
de liste, pour que la décision reste vérifiable.

## Résultats mesurés

| | v1.0 (dry-run 29/11 00h38) | v1.1 (dry-run 29/11 22h36) | v1.1 (export réel 29/11 23h13) |
|---|---|---|---|
| Domaines candidats | 50 156 | 160 591 | 269 270 |
| Domaines exclus | 2 612 (5,2 %) | **30** (0,02 %) | **45** (0,02 %) |
| Sous-domaines gardés en `misp_wl` | 0 | **14 420** | **17 283** |
| Exclusions via « Top 10K Tranco » | 2 596 | 8 | 13 |

(Le volume de domaines a augmenté entre les passages : l'import du feed CIRCL n'était pas terminé.)

## Conséquences

- Plus de 17 000 domaines malveillants hébergés sur des plateformes populaires restent détectés.
- Ils le sont au niveau 7 (« infrastructure partagée ») : l'analyste sait qu'ils demandent
  une vérification, ce qui limite le bruit.
- Le fichier d'audit `/var/log/misp2wazuh/warninglist_audit.csv` liste chaque domaine
  concerné avec la liste et la valeur `matched` : chaque décision est contrôlable.
