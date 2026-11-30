# Procédure — test de bout en bout de la détection (phase 1)

Objectif : prouver que toute la chaîne fonctionne, de MISP jusqu'à l'alerte Wazuh, avec un IoC
**contrôlé et inoffensif**. Exécutée avec succès le 30/11/2026 (alerte 100204, niveau 12).

```
MISP (événement de test) → export_misp_cdb.py → liste CDB misp_sha256 → règle 100204 → alerte
```

## Principe

L'IoC est l'empreinte SHA256 d'un fichier texte dont le contenu est fixé à l'avance :

```bash
printf 'MISP2Wazuh - fichier de test inoffensif\n' | sha256sum
# 1de25a148d093776cf35f1f7c6ef9bea5e39710d3c3931e99e2df2b9167691f7
```

Le contenu étant identique partout, l'empreinte est la même sur toutes les VMs : aucune valeur à
copier d'une machine à l'autre, et aucun échantillon malveillant n'est nécessaire.

## 1. Créer l'IoC dans MISP (manager)

```bash
misp() { curl -s --cacert /home/vboxuser/misp-docker/ssl/cert.pem \
  -H "Authorization: $(cat /root/.misp2wazuh.key)" -H "Accept: application/json" \
  -H "Content-Type: application/json" "https://192.168.11.50:8443$1" "${@:2}"; }

misp /events/add -d '{"Event":{"info":"MISP2Wazuh - test de bout en bout (IoC inoffensif)","distribution":0,"threat_level_id":4,"analysis":2,"Attribute":[{"type":"sha256","category":"Payload delivery","value":"1de25a148d093776cf35f1f7c6ef9bea5e39710d3c3931e99e2df2b9167691f7","to_ids":true,"comment":"Fichier texte de test MISP2Wazuh"}]}}' | jq '.Event.id, .Event.info'
```

Sur le lab : événement n° 1836.

## 2. Exporter vers Wazuh (manager)

```bash
python3 /opt/misp2wazuh/export_misp_cdb.py --restart-manager
grep 1de25a14 /var/ossec/etc/lists/misp_sha256          # 1de25a14…91f7:misp
systemctl show wazuh-manager -p ActiveEnterTimestamp    # postérieur à l'export
```

(Ou attendre le prochain passage du timer horaire.)

## 3. Surveiller un dossier en temps réel (agent Linux, en root)

```bash
mkdir -p /root/m2w-test
grep -q m2w-test /var/ossec/etc/ossec.conf || sed -i 's|^\(\s*\)<syscheck>|&\n\1  <directories realtime="yes" check_all="yes">/root/m2w-test</directories>|' /var/ossec/etc/ossec.conf
systemctl restart wazuh-agent
grep "6012" /var/ossec/logs/ossec.log | tail -1          # FIM temps réel démarrée après le redémarrage
```

## 4. Déposer le fichier (agent)

```bash
printf 'MISP2Wazuh - fichier de test inoffensif\n' > /root/m2w-test/test-ioc.txt
sha256sum /root/m2w-test/test-ioc.txt
```

Pour rejouer le test : supprimer le fichier, attendre quelques secondes, le recréer (nouvel
événement « fichier ajouté »).

## 5. Vérifier l'alerte (manager)

```bash
grep -a '"id":"100204"' /var/ossec/logs/alerts/alerts.json | tail -1 | \
  jq '{regle: .rule.description, niveau: .rule.level, agent: .agent.name, fichier: .syscheck.path, sha256: .syscheck.sha256_after, mitre: .rule.mitre.id, heure: .timestamp}'
```

`grep -a` : sur le lab, `alerts.json` contient des octets non textuels et `grep` le traite sinon
comme un fichier binaire.

Dashboard : **Threat Hunting**, filtre `rule.id:100204`.

## Résultat du 30/11/2026

| Champ | Valeur |
|---|---|
| Règle | 100204, niveau 12 |
| Agent | osboxes |
| Fichier | `/root/m2w-test/test-ioc.txt` |
| MITRE | T1105 |
| Heure | 2026-11-30 00:33:42 UTC |

Captures : [terminal](screenshots/2026-11-30/01-test-bout-en-bout-alerte-100204.png),
[dashboard](screenshots/2026-11-30/02-dashboard-threat-hunting-alerte-100204.png).

Le premier essai n'avait déclenché aucune alerte : les règles utilisaient `syscheck.sha256_after`,
nom qui n'existe que dans le JSON de l'alerte ; pendant l'évaluation, le champ s'appelle `sha256`
(voir [`rules/README.md`](../rules/README.md)). Une validation de syntaxe (`wazuh-analysisd -t`) ne
détecte pas ce type d'erreur : seul un test de bout en bout le fait.

## À venir

Même procédure pour les règles réseau quand l'endpoint Windows + Sysmon sera en place :
- **100202** (DNS, Sysmon EID 22) : `Resolve-DnsName <domaine de test>` ;
- **100200** (connexion, Sysmon EID 3) : `Test-NetConnection <IP de test> -Port 443`.
