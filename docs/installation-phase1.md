# Installation — phase 1 (export MISP → listes CDB → règles Wazuh)

Procédure suivie sur le lab (Wazuh 4.8.2 all-in-one et MISP 2.5.46 sur la même VM Ubuntu 24.04).
Toutes les commandes sont exécutées en root sur le manager Wazuh.

## Prérequis

- Un compte MISP dédié (ex. `wazuh@misp.lab`, rôle *User*) et sa clé API.
- Le certificat de MISP (ici auto-signé, `ssl/cert.pem` de misp-docker) pour valider le TLS.

```bash
apt install -y python3-requests python3-yaml jq
```

Clé API générée en ligne de commande, sans jamais l'afficher :

```bash
cd /home/vboxuser/misp-docker
MISP_KEY=$(docker compose exec -T --user www-data misp-core \
  /var/www/MISP/app/Console/cake user change_authkey wazuh@misp.lab 2>/dev/null \
  | grep -oE '[A-Za-z0-9]{40}' | tail -1)
install -m 600 /dev/null /root/.misp2wazuh.key && printf '%s' "$MISP_KEY" > /root/.misp2wazuh.key
```

## 1. Installer le script

```bash
mkdir -p /opt/misp2wazuh
cp scripts/export_misp_cdb.py scripts/warninglist_tiers.yml /opt/misp2wazuh/
python3 /opt/misp2wazuh/export_misp_cdb.py --help
```

Le script cherche `warninglist_tiers.yml` dans son propre dossier.

## 2. Premier passage (dry-run)

Le premier passage remplit le cache des warninglists (de l'ordre d'une heure pour ~300 000 IP et
domaines). Le lancer en arrière-plan :

```bash
mkdir -p /var/log/misp2wazuh
nohup python3 /opt/misp2wazuh/export_misp_cdb.py --dry-run > /var/log/misp2wazuh/dryrun.log 2>&1 &
tail -f /var/log/misp2wazuh/dryrun.log
```

Arrêt propre si besoin (les vérifications déjà faites restent dans le cache) :
`pkill -INT -f export_misp_cdb.py`.

Fichiers produits, y compris en dry-run :

| Fichier | Contenu |
|---|---|
| `/var/log/misp2wazuh/export_metrics.json` | Métriques de l'exécution |
| `/var/log/misp2wazuh/warninglist_audit.csv` | Chaque IoC exclu ou reclassé, avec la warninglist |
| `/var/lib/misp2wazuh/warninglist_cache.json` | Cache des vérifications (mode 600) |

## 3. Export réel

```bash
python3 /opt/misp2wazuh/export_misp_cdb.py
ls -la /var/ossec/etc/lists/misp_*
```

Les cinq listes (`misp_ip`, `misp_domain`, `misp_md5`, `misp_sha1`, `misp_sha256`) sont écrites
en `root:wazuh`, mode 660.

## 4. Déclarer les listes dans `ossec.conf`

```bash
cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-misp2wazuh
grep -q "etc/lists/misp_ip" /var/ossec/etc/ossec.conf || sed -i 's|^\(\s*\)<list>etc/lists/audit-keys</list>|&\n\1<list>etc/lists/misp_ip</list>\n\1<list>etc/lists/misp_domain</list>\n\1<list>etc/lists/misp_md5</list>\n\1<list>etc/lists/misp_sha1</list>\n\1<list>etc/lists/misp_sha256</list>|' /var/ossec/etc/ossec.conf
grep -n "etc/lists/" /var/ossec/etc/ossec.conf
```

## 5. Installer les règles

```bash
install -o wazuh -g wazuh -m 660 rules/misp2wazuh_rules.xml /var/ossec/etc/rules/misp2wazuh_rules.xml
/var/ossec/bin/wazuh-analysisd -t && echo "CONFIG OK"
```

Ne redémarrer **que** si la validation passe :

```bash
systemctl restart wazuh-manager
systemctl show wazuh-manager -p ActiveEnterTimestamp
```

> Piège rencontré : en copiant le fichier de règles par collage (nano ou terminal), le contenu a
> été tronqué deux fois sans message d'erreur. `wazuh-analysisd -t` l'a détecté
> (`End of file and some elements were not closed`) avant le redémarrage. Toujours vérifier le
> nombre de lignes et l'empreinte `sha256sum` d'un fichier collé.

## 6. Recommandé

```bash
# Limite de champs du décodeur JSON (erreurs "Too many fields for JSON decoder" sur le lab)
grep -q decoder_order_size /var/ossec/etc/local_internal_options.conf || \
  echo "analysisd.decoder_order_size=1024" >> /var/ossec/etc/local_internal_options.conf

# wazuh-indexer : délai de démarrage plus long (timeouts au boot sur le lab)
mkdir -p /etc/systemd/system/wazuh-indexer.service.d
printf '[Service]\nTimeoutStartSec=300\n' > /etc/systemd/system/wazuh-indexer.service.d/timeout.conf
systemctl daemon-reload
```

## 7. Exports suivants

```bash
python3 /opt/misp2wazuh/export_misp_cdb.py --restart-manager
```

Avec le cache rempli, l'étape warninglists prend quelques secondes ; le manager n'est redémarré
que si une liste a changé, et seulement après validation de la configuration.

## 8. Planification horaire (timer systemd)

Unités : [`deploy/systemd/`](../deploy/systemd/).

```bash
install -m 644 deploy/systemd/misp2wazuh-export.service deploy/systemd/misp2wazuh-export.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now misp2wazuh-export.timer
```

| Choix | Raison |
|---|---|
| `OnBootSec=20min` puis `OnUnitActiveSec=1h` | Laisser Wazuh, l'indexer et MISP démarrer avant le premier export (l'indexer tombait en timeout quand tout démarrait en même temps) |
| `RandomizedDelaySec=5min` | Éviter de toujours tomber à la même minute que d'autres tâches |
| `Type=oneshot` | Une exécution ne démarre jamais tant que la précédente n'est pas terminée |
| `--restart-manager` | Redémarrage de Wazuh uniquement si une liste a changé, après `wazuh-analysisd -t` |
| `--log-format json` | Une ligne JSON par événement dans journald |
| `Nice=10`, `IOSchedulingClass=idle` | Ne pas ralentir MISP ni Wazuh |
| `ProtectSystem=full`, `ProtectHome=read-only`, `PrivateTmp`, `NoNewPrivileges` | Le script n'écrit que dans `/var` ; `/usr`, `/etc` et `/home` lui sont inutiles en écriture |

Suivi :

```bash
systemctl list-timers misp2wazuh-export.timer --no-pager
journalctl -u misp2wazuh-export -n 20 --no-pager
cat /var/log/misp2wazuh/export_metrics.json
```

Exécution immédiate (test) : `systemctl start misp2wazuh-export.service`.
