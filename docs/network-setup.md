# Configuration réseau du lab

## Topologie

Toutes les VM sont sur un réseau **NAT Network** VirtualBox nommé `NatNetwork`,
plage `192.168.11.0/24`, passerelle `192.168.11.1`. Ce mode permet aux VM de
communiquer entre elles tout en gardant l'accès Internet.

| Hôte | Rôle | IP | Notes |
|------|------|-----|-------|
| ubuntu | Serveur Wazuh 4.8.2 (manager+indexer+dashboard) + MISP 2.5.46 (Docker, port 8443) | 192.168.11.50 | IP statique (netplan) |
| osboxes | Endpoint Linux + agent Wazuh 4.7.3 | 192.168.11.100 | DHCP (IP statique .51 prévue) |
| windows | Endpoint Windows + agent Wazuh 4.8.2 + Sysmon | DHCP | connecté le 30/11/2026 |

## Piège rencontré & résolution

**Symptôme** : l'agent (osboxes) ne pouvait pas joindre le manager
(`100% packet loss` sur `ping 192.168.11.50`).

**Cause racine** : incohérence à 3 niveaux dans VirtualBox.
1. Le manager avait une IP statique `192.168.11.50` (netplan) sur une plage
   différente de celle réellement servie par le NatNetwork.
2. Le NatNetwork était initialement en `10.0.2.0/24`.
3. Après changement de la plage réseau, le **serveur DHCP** du NatNetwork
   restait configuré sur l'ancien pool `10.0.2.x` (réglage séparé de la plage).

**Résolution** (commandes hôte, via VBoxManage) :
\`\`\`powershell
VBoxManage natnetwork modify --netname NatNetwork --network "192.168.11.0/24" --enable
VBoxManage dhcpserver modify --netname NatNetwork --ip 192.168.11.3 \
  --netmask 255.255.255.0 --lowerip 192.168.11.100 --upperip 192.168.11.200
VBoxManage natnetwork stop  --netname NatNetwork
VBoxManage natnetwork start --netname NatNetwork
\`\`\`
Puis renouvellement DHCP côté agent : `sudo dhclient -r && sudo dhclient`.

## Leçon retenue

Sous VirtualBox, la **plage réseau** d'un NatNetwork et son **serveur DHCP** sont
deux réglages indépendants : changer l'un sans l'autre casse la distribution d'IP.
Toujours vérifier `VBoxManage list dhcpservers` après modification.

## Enregistrement de l'agent

\`\`\`bash
# Sur l'endpoint : pointer vers le manager dans /var/ossec/etc/ossec.conf (<address>)
sudo /var/ossec/bin/agent-auth -m 192.168.11.50
sudo systemctl restart wazuh-agent
\`\`\`