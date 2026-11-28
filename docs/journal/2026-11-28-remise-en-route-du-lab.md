# Journal — 28/11/2026 : remise en route du lab et premiers pas du pipeline

Session de reprise après deux mois d'arrêt. Objectif : retrouver une pile Wazuh + MISP
fonctionnelle, débloquer MISP (bloqué depuis septembre) et poser les bases de la phase 1.

Captures : [`docs/screenshots/2026-11-28/`](../screenshots/2026-11-28/).
Les secrets visibles sur certaines captures (clés API, mots de passe) ont été masqués avant publication.

---

## 1. Wazuh

### 1.1 wazuh-indexer arrêté au démarrage

- **Symptôme** : manager et dashboard actifs, indexer en `failed (Result: timeout)`, `status=143`.
  Dashboard inaccessible ([04](../screenshots/2026-11-28/04-wazuh-indexer-timeout-au-boot.png)).
- **Diagnostic** : RAM (8,1 Go disponibles) et disque (8 % utilisés) hors de cause
  ([05](../screenshots/2026-11-28/05-verification-ram.png), [06](../screenshots/2026-11-28/06-verification-disque.png)).
  `status=143` = SIGTERM envoyé par systemd : l'indexer n'a pas planté, il a dépassé le délai de démarrage.
  Même au calme, il met **53 s** à démarrer ([07](../screenshots/2026-11-28/07-wazuh-indexer-redemarre.png)) ;
  au boot, en concurrence avec le manager, le dashboard et les conteneurs MISP, il dépasse la limite.
- **Correction** : redémarrage, puis drop-in systemd pour éviter la récidive :

```bash
mkdir -p /etc/systemd/system/wazuh-indexer.service.d
printf '[Service]\nTimeoutStartSec=300\n' > /etc/systemd/system/wazuh-indexer.service.d/timeout.conf
systemctl daemon-reload
```

### 1.2 Dashboard « injoignable »

- **Cause** : simple erreur d'adresse dans le navigateur (`http://192.168.100.50` au lieu de
  `https://192.168.11.50`) ([08](../screenshots/2026-11-28/08-dashboard-mauvaise-ip-dans-firefox.png)).
  Vérifier `ip -br a` avant de soupçonner le réseau.

### 1.3 Réinitialisation du mot de passe `admin`

- `wazuh-passwords-tool.sh` n'accepte que les symboles `. * + ? -` (le `!` est refusé).
- Après changement du mot de passe `admin`, Filebeat garde l'ancien en mémoire :
  `systemctl restart filebeat` puis `filebeat test output` → `talk to server... OK`
  ([10](../screenshots/2026-11-28/10-reset-mot-de-passe-admin-et-test-filebeat-masque.png)).
  Le dashboard (`kibanaserver`) et l'API (`wazuh-wui`) utilisent d'autres comptes et ne sont pas concernés.

### 1.4 Agent osboxes bloqué

- **Symptôme** : service `wazuh-agent` actif, mais agent 004 *disconnected* dans le dashboard
  ([11](../screenshots/2026-11-28/11-agent-004-deconnecte.png)).
- **Cause** : osboxes a démarré deux heures avant le serveur. Après une série de `Connection refused`,
  l'agent a tenté une réinscription et attendait depuis 2 h 20 une réponse (`Waiting for server reply`)
  sans plus jamais réessayer ([13](../screenshots/2026-11-28/13-agent-bloque-waiting-for-server-reply.png)).
- **Correction** : `systemctl restart wazuh-agent` ([14](../screenshots/2026-11-28/14-agent-redemarre-modules.png)).
  Agent *active*, ID 004 conservé, alertes visibles dans le dashboard
  ([15](../screenshots/2026-11-28/15-agent-004-actif-alertes-pci.png)).
- **Règle d'exploitation** : démarrer la VM serveur en premier, les VMs agents ensuite.
- **Remarque** : osboxes est en EST, le serveur en UTC → à aligner (`timedatectl set-timezone UTC`),
  sinon les chronologies d'investigation sont décalées.

---

## 2. MISP (bloqué depuis septembre)

### 2.1 nginx ne démarre pas : conflit de port

- **Symptôme** : `failed to bind host port 0.0.0.0:443 ... address already in use`
  ([16](../screenshots/2026-11-28/16-misp-nginx-conflit-port-443.png)).
- **Cause** : `NGINX_HTTPS_PORT=8443` était resté commenté dans `.env` → nginx tentait le port 443,
  déjà occupé par le dashboard Wazuh. C'était probablement le vrai blocage de septembre.
  `BASE_URL` était par ailleurs en `http://` alors que MISP est servi en HTTPS.
- **Correction** : `NGINX_HTTPS_PORT=8443` et `BASE_URL=https://192.168.11.50:8443`.

### 2.2 misp-core *unhealthy* après la modification

- Changer `BASE_URL` recrée le conteneur misp-core, qui rejoue toute son initialisation ;
  `docker compose` abandonne au bout de ~80 s ([17](../screenshots/2026-11-28/17-misp-core-unhealthy-apres-recreation.png)).
  Il suffit d'attendre l'état *healthy* puis de relancer `docker compose up -d`
  ([18](../screenshots/2026-11-28/18-misp-6-conteneurs-ok.png)).

### 2.3 nginx redémarre en boucle : certificat absent

- **Symptôme** : `Unable to connect` ([19](../screenshots/2026-11-28/19-misp-unable-to-connect-masque.png)),
  conteneur nginx en `Restarting`, log `BASE_URL starts with https://, but SSL certificate is NOT present`.
- **Cause** : dans cette version de misp-docker, nginx est un conteneur séparé qui ne génère plus de
  certificat ; il attend `cert.pem` et `key.pem` dans `./ssl`, lisibles par l'utilisateur 101.
- **Correction** : certificat auto-signé incluant l'IP du lab (réutilisable pour valider le TLS
  dans les scripts, au lieu de `verify=False`) :

```bash
mkdir -p ssl
openssl req -x509 -nodes -newkey rsa:4096 -days 825 \
  -keyout ssl/key.pem -out ssl/cert.pem -subj '/CN=misp.lab' \
  -addext "subjectAltName = IP:192.168.11.50, DNS:localhost, IP:127.0.0.1"
chgrp 101 ssl/key.pem && chmod 640 ssl/key.pem
docker compose restart misp-nginx
```

- Résultat : nginx *healthy* sur `0.0.0.0:8443` ([20](../screenshots/2026-11-28/20-misp-nginx-healthy-port-8443.png)),
  connexion réussie ([22](../screenshots/2026-11-28/22-misp-connecte-events-vide.png)).

### 2.4 Configuration

- Workers : toutes les files OK ([24](../screenshots/2026-11-28/24-misp-workers-1.png), [25](../screenshots/2026-11-28/25-misp-workers-2.png)).
- Feeds activés : CIRCL OSINT, Botvrij.eu, Feodo IP Blocklist
  ([30](../screenshots/2026-11-28/30-misp-enabled-feeds.png), [31](../screenshots/2026-11-28/31-misp-jobs-fetch-feeds.png)).
- `MISP.disable_emailing = true` : chaque événement importé déclenchait un job d'e-mail d'alerte inutile,
  et un lab ne doit pas pouvoir envoyer d'e-mails ([41](../screenshots/2026-11-28/41-misp-disable-emailing.png)).
- Warninglists : 225 chargées mais **désactivées** (`checkValue` ne renvoyait rien, même pour `8.8.8.8`).
  Activation de toutes les listes via l'API (clé admin temporaire) :
  `POST /warninglists/toggleEnable` avec `{"name":"%","enabled":1}`.

### 2.5 Compte d'intégration et clé API

- Compte dédié `wazuh@misp.lab`, rôle *User* : sightings autorisés (boucle de retour, phase 4),
  pas de droits de synchronisation (moindre privilège) ([32](../screenshots/2026-11-28/32-misp-compte-integration-wazuh.png)).
- Le presse-papier n'étant pas partagé entre Windows et la VM, la clé a été générée en ligne de commande
  et stockée directement dans un fichier root, sans jamais apparaître à l'écran :

```bash
MISP_KEY=$(docker compose exec -T --user www-data misp-core \
  /var/www/MISP/app/Console/cake user change_authkey wazuh@misp.lab 2>/dev/null \
  | grep -oE '[A-Za-z0-9]{40}' | tail -1)
install -m 600 /dev/null /root/.misp2wazuh.key && printf '%s' "$MISP_KEY" > /root/.misp2wazuh.key
```

- Test : `GET /servers/getVersion` avec `--cacert ssl/cert.pem` → `2.5.46`, `perm_sighting: true`,
  `perm_sync: false` ([39](../screenshots/2026-11-28/39-api-premieres-requetes.png)).

---

## 3. Exploration des données (base des décisions de conception)

| Observation | Capture | Conséquence |
|---|---|---|
| 15 845 IPs `to_ids` | [43](../screenshots/2026-11-28/43-api-impact-warninglists-comptage.png) | Détection de masse par listes CDB, pas d'appel API par événement |
| IPs Feodo sans aucun tag | [39](../screenshots/2026-11-28/39-api-premieres-requetes.png) | L'enrichissement doit gérer les IoC sans contexte |
| Événement CIRCL de 2015, `tlp:white`, aucune galaxie | [42](../screenshots/2026-11-28/42-api-contexte-evenement-circl.png) | Decay par âge ; filtrage TLP possible |
| 86 événements sur ~600 avec une galaxie MITRE | — | Mapping MITRE en deux temps |
| Filtre global warninglists : 40 % des IPs exclues | [43](../screenshots/2026-11-28/43-api-impact-warninglists-comptage.png), [44](../screenshots/2026-11-28/44-api-top10-warninglists.png) | Warninglists à deux niveaux ([ADR 0001](../adr/0001-warninglists-deux-niveaux.md)) |

Détail des mesures : [`metrics/2026-11-28-warninglist-impact.md`](../../metrics/2026-11-28-warninglist-impact.md).

---

## 4. Phase 1 démarrée

- [`scripts/export_misp_cdb.py`](../../scripts/export_misp_cdb.py) : export MISP → listes CDB
  (pagination, normalisation, politique warninglists, garde-fou anti-vidage, écriture atomique,
  métriques et logs JSON).
- [`scripts/warninglist_tiers.yml`](../../scripts/warninglist_tiers.yml) : politique à deux niveaux.
- [`rules/misp2wazuh_rules.xml`](../../rules/misp2wazuh_rules.xml) : règles 100200–100205
  (Sysmon EID 3 et 22, FIM).

Prochaine étape : premier `--dry-run` sur le vrai MISP, puis export réel, déclaration des listes
dans `ossec.conf`, installation des règles et test de bout en bout.
