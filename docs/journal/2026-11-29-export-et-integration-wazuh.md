# Journal — 29/11/2026 : export MISP → CDB sur le lab et intégration dans Wazuh

Suite du [28/11](2026-11-28-remise-en-route-du-lab.md). Objectif : faire tourner
`export_misp_cdb.py` sur les vraies données, corriger ce que le passage à l'échelle révèle,
puis charger les listes et les règles dans Wazuh.

Mesures détaillées : [`metrics/2026-11-29-export-v1.0-vs-v1.1.md`](../../metrics/2026-11-29-export-v1.0-vs-v1.1.md).

---

## 1. Premier dry-run (v1.0) : ce que le passage à l'échelle a révélé

185 728 attributs, 166 858 valeurs à vérifier contre les warninglists, **1 h 17** au total.

- **Coupure pendant l'export** : un appel `checkValue` a dépassé 300 s. La reprise
  automatique (urllib3, backoff) a renvoyé le lot et l'export a terminé sans perte
  ([avant](../screenshots/2026-11-29/01-dry-run-v1.0-timeout-et-reprise.png),
  [après](../screenshots/2026-11-29/02-dry-run-v1.0-reprise-reussie.png)).
- **Politique à deux niveaux validée sur les IP** : 11 exclusions sur 23 701, contre 40 % avec
  le filtre global de MISP.
- **Défaut de la politique sur les domaines** : 2 596 domaines exclus via « Top 10K Tranco »
  contre 11 via « Top 10,000 Cloudflare ». Cause : les warninglists de type `hostname`
  correspondent aux sous-domaines (`phishing-test.blogspot.com` → `matched: blogspot.com`).
  → [ADR 0002](../adr/0002-correspondance-exacte-domaines.md).
- **Temps d'exécution incompatible avec un export horaire** et aucune reprise possible en cas
  d'interruption (pas de cache).

## 2. Version 1.1

| Problème | Correction |
|---|---|
| Domaines malveillants exclus via leur domaine parent | Exclusion d'un domaine seulement sur correspondance exacte (`matched == valeur`) |
| 1 h 17 à chaque export | Cache persistant des warninglists, invalidé par une empreinte (id, version, activation des 225 listes) |
| Coupure = export perdu | Vérification de MISP (`/servers/getVersion`), attente de son retour, renvoi du même lot ; découpage du lot seulement si MISP répond mais que le lot échoue ; cache sauvegardé régulièrement et sur Ctrl+C |
| ~93 000 hashes vérifiés via l'API pour 6 correspondances | Hashes comparés localement aux warninglists de hashes (8 listes, téléchargées via `/warninglists/view`) |
| Métriques perdues en dry-run | Métriques et fichier d'audit écrits à chaque exécution |

Tests sur un faux serveur MISP avant déploiement : sous-domaine gardé, correspondance exacte
exclue, coupure de 12 s absorbée, valeur pathologique isolée, cache réutilisé puis invalidé,
Ctrl+C sans perte.

## 3. Dry-run v1.1 : réglage de la taille des lots

Avec des lots de 250 valeurs, ~13 valeurs/s
([capture](../screenshots/2026-11-29/03-dry-run-v1.1-lots-de-250-trop-lents.png)) contre ~33 avec
des lots de 1 000. En comparant les deux mesures : **~15 s de coût fixe par appel `checkValue`**
côté MISP. Relance avec des lots de 2 000 (le cache a conservé les 21 750 valeurs déjà vérifiées).

Résultat (22h36) : 30 domaines exclus au lieu de 2 612, 14 420 sous-domaines gardés en `misp_wl`,
0 valeur non vérifiée, 0 coupure. MISP était passé à 301 223 attributs : l'import du feed CIRCL
n'était pas terminé lors du premier dry-run.

## 4. Export réel et intégration dans Wazuh

- Export réel (23h13) : **391 925 IoC** écrits dans 5 listes CDB, 60 exclus, 45 083 en `misp_wl`
  (MISP à 419 813 attributs).
- Listes déclarées dans `ossec.conf` après `audit-keys`, règles 100200–100205 installées.
- **Collage tronqué** : le fichier de règles collé dans nano puis dans le terminal a été coupé deux
  fois sans message. `wazuh-analysisd -t` a bloqué le redémarrage (`End of file and some elements
  were not closed`). Solution : écrire le fichier en blocs courts (`cat <<'EOF'`) et vérifier
  `wc -l` + `sha256sum` après chaque bloc.
- Manager redémarré avec les listes et les règles (compilation des `.cdb` : ~20 Mo pour ~390 000 entrées).
- Erreurs préexistantes `Too many fields for JSON decoder` (~56 000 depuis minuit, sans lien avec
  le projet) → `analysisd.decoder_order_size=1024` dans `local_internal_options.conf`, à confirmer.
- Second export avec cache plein : étape warninglists en **4 s**, seule `misp_sha256` modifiée
  (IoC de test), redémarrage automatique du manager après validation de la configuration.

## 5. Test de bout en bout (30/11) ✅

- Événement MISP n° 1836 « MISP2Wazuh - test de bout en bout (IoC inoffensif) » : SHA256
  `1de25a148d093776cf35f1f7c6ef9bea5e39710d3c3931e99e2df2b9167691f7` d'un fichier texte connu
  (`printf 'MISP2Wazuh - fichier de test inoffensif\n'`), `to_ids` activé. Le contenu étant fixé,
  l'empreinte est identique sur toutes les VMs : rien à copier de l'une à l'autre.
- Exporté dans `misp_sha256` (`1de25a14…91f7:misp`), manager redémarré.
- Sur osboxes : `<directories realtime="yes" check_all="yes">/root/m2w-test</directories>` dans
  `<syscheck>`, redémarrage de l'agent, attente du log `6012` (FIM temps réel démarrée), création du fichier.
- **Premier essai : aucune alerte 100204.** L'IoC était dans la liste et la FIM avait vu le fichier :
  le défaut était dans les règles. Pendant l'évaluation, le décodeur FIM expose les champs sous les
  noms `file`, `md5`, `sha256` (`src/analysisd/decoders/syscheck.c`) ; `syscheck.sha256_after` et
  `syscheck.path` n'existent que dans le JSON de l'alerte finale. Correction des règles 100204/100205
  (`field="sha256"`, `field="md5"`, `$(file)`), redémarrage, suppression puis recréation du fichier.
- **Second essai : alerte 100204**, niveau 12, agent `osboxes`, `/root/m2w-test/test-ioc.txt`,
  SHA256 `1de25a14…`, MITRE T1105, 30/11/2026 00:33:42 UTC
  ([terminal](../screenshots/2026-11-30/01-test-bout-en-bout-alerte-100204.png),
  [dashboard Threat Hunting](../screenshots/2026-11-30/02-dashboard-threat-hunting-alerte-100204.png) :
  1 alerte de niveau ≥ 12, groupes `misp2wazuh`, `misp_hash`, `misp_ioc`, `threat_intel`).
- Remarque : `grep` traite `alerts.json` comme un fichier binaire (octets non textuels dans certains
  événements) ; utiliser `grep -a`.

La chaîne MISP → export → liste CDB → règle Wazuh → alerte est validée pour les hashes (FIM Linux).
Restent les règles réseau (Sysmon EID 3 et 22), qui nécessitent l'endpoint Windows.
