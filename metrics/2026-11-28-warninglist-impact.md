# Mesure — impact des warninglists MISP sur les IoC réseau (28/11/2026)

## Contexte

- MISP 2.5.46, feeds CIRCL OSINT, Botvrij.eu et Feodo IP Blocklist (import CIRCL encore partiel).
- 225 warninglists activées.
- Périmètre : attributs `ip-dst` marqués `to_ids`.

## Méthode

```bash
misp() { curl -s --cacert /home/vboxuser/misp-docker/ssl/cert.pem \
  -H "Authorization: $(cat /root/.misp2wazuh.key)" -H "Accept: application/json" \
  -H "Content-Type: application/json" "https://192.168.11.50:8443$1" "${@:2}"; }

misp /attributes/restSearch -d '{"returnFormat":"text","type":"ip-dst","to_ids":1}' | sort -u > /tmp/all.txt
misp /attributes/restSearch -d '{"returnFormat":"text","type":"ip-dst","to_ids":1,"enforceWarninglist":1}' | sort -u > /tmp/kept.txt
comm -23 /tmp/all.txt /tmp/kept.txt > /tmp/excluded.txt
jq -R . /tmp/excluded.txt | jq -s . | misp /warninglists/checkValue -d @- \
  | jq -r '[.[][] | .name] | group_by(.) | map({n: length, list: .[0]}) | sort_by(-.n) | .[:10][] | "\(.n)\t\(.list)"'
```

## Résultats

| | IPs uniques |
|---|---|
| Total `to_ids` | 15 845 |
| Gardées avec `enforceWarninglist` | 9 436 |
| Exclues | 6 409 (40,4 %) |

| Warninglist | IPs exclues |
|---|---|
| Specialized list of vpn-ipv4 addresses belonging to common VPN providers and datacenters | 6 195 |
| List of known Amazon AWS IP address ranges | 630 |
| List of known DigitalOcean IP address ranges | 607 |
| List of known Hetzner IP address ranges | 352 |
| List of known GoDaddy IP address ranges | 278 |
| List of known Leaseweb IP address ranges | 258 |
| List of known Vultr IP address ranges | 203 |
| List of known Microsoft Azure Datacenter IP Ranges | 125 |
| List of known Alibaba Cloud IP address ranges | 104 |
| List of known GitHub IP ranges | 99 |

Captures : [comptage](../docs/screenshots/2026-11-28/43-api-impact-warninglists-comptage.png),
[top 10](../docs/screenshots/2026-11-28/44-api-top10-warninglists.png).

## Autres mesures de la session

- Événements portant une galaxie `mitre-attack-pattern` : 86 sur ~600 importés à 16h37 (≈ 1 sur 7).
- Contrôle `checkValue` : `50.16.16.211` et `34.204.119.63` (IPs Feodo) → AWS + VPN/datacenters ;
  `8.8.8.8` → résolveurs DNS publics.

## Conclusion

Voir [ADR 0001](../docs/adr/0001-warninglists-deux-niveaux.md) : exclusion limitée aux listes
certainement bénignes, pénalité de score pour les infrastructures partagées.
