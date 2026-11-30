# Jeux de données d'exemple

⚠️ UNIQUEMENT des IoC SYNTHÉTIQUES à but de test.
Ne jamais committer d'indicateurs réels issus de feeds sous licence
(abuse.ch, CIRCL…). Voir les conditions de redistribution de chaque feed.

## IoC de test utilisés sur le lab

| Type | Valeur | Usage |
|---|---|---|
| SHA256 | `1de25a148d093776cf35f1f7c6ef9bea5e39710d3c3931e99e2df2b9167691f7` | Empreinte du contenu `printf 'MISP2Wazuh - fichier de test inoffensif\n'` — test de la règle 100204 ([procédure](../../docs/test-bout-en-bout.md)) |

Le contenu étant fixé, l'empreinte est identique sur toutes les machines : aucun échantillon
malveillant n'est nécessaire.

Les tests automatisés utilisent leurs propres valeurs fictives : voir
[`tests/mock_misp.py`](../../tests/mock_misp.py).
