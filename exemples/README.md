# Exemples

## lab

| Fichier | Contenu |
|---|---|
| `rapport-openvas.xml` | Rapport reconstitué au format XML de Greenbone, correspondant au lab décrit dans [docs/lab.md](../docs/lab.md). Les adresses, les services et les failles sont ceux du lab ; les identifiants des tests (OID) sont fictifs. |
| `inventaire.csv` | Inventaire des hôtes du lab. L'adresse 192.168.56.30 n'y figure pas volontairement, pour montrer le traitement d'un hôte inconnu. |
| `kev-extrait.json` | Extrait du catalogue KEV limité aux CVE du lab, au format du flux officiel. |
| `epss-extrait.csv` | Extrait des scores EPSS des CVE du lab, au format du fichier quotidien de FIRST. |

Les deux extraits sont figés pour que la démonstration donne toujours le même résultat, avec ou sans accès réseau. Les scores EPSS évoluent chaque jour : sur un vrai scan, l'outil interroge les flux officiels et peut aboutir à d'autres priorités.

## sortie

Plan de remédiation produit par la commande suivante, lancée depuis la racine du dépôt :

```
ovtriage analyser exemples/lab/rapport-openvas.xml \
    --inventaire exemples/lab/inventaire.csv \
    --kev exemples/lab/kev-extrait.json \
    --epss exemples/lab/epss-extrait.csv \
    --sortie exemples/sortie
```

`make demo` fait la même chose.
