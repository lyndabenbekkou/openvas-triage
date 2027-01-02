# openvas-triage

[![tests](https://github.com/lyndabenbekkou/openvas-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/lyndabenbekkou/openvas-triage/actions/workflows/tests.yml)

Un scan OpenVAS sort vite des centaines de lignes triées par CVSS, et on ne sait pas par où commencer. Ce script reprend le rapport et classe les corrections de P1 (7 jours) à P4 (180 jours), selon :

- le catalogue KEV de la CISA (faille déjà exploitée ou non)
- le score EPSS (probabilité qu'elle le soit bientôt)
- le score CVSS
- la machine touchée : exposée sur internet, critique, isolée...

![Plan de remédiation du lab](docs/img/plan-remediation.png)

## Essayer

Python 3.11 minimum.

```
git clone https://github.com/lyndabenbekkou/openvas-triage.git
cd openvas-triage
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

ovtriage analyser exemples/lab/rapport-openvas.xml \
    --inventaire exemples/lab/inventaire.csv \
    --kev exemples/lab/kev-extrait.json \
    --epss exemples/lab/epss-extrait.csv \
    --sortie plan
```

Le plan sort en HTML, Markdown, CSV et JSON. Le résultat est aussi dans [exemples/sortie](exemples/sortie).

Le rapport d'exemple a été reconstitué au format Greenbone, ce n'est pas un vrai scan.

Avec un vrai rapport, les flux KEV et EPSS sont téléchargés automatiquement :

```
ovtriage analyser rapport.xml --inventaire inventaire.csv --sortie plan
```

`ovtriage analyser --help` donne les autres options. Les règles de tri sont dans [docs/methode.md](docs/methode.md) et le montage du lab dans [docs/lab.md](docs/lab.md).

## À savoir

- Deux failles sont regroupées seulement si Greenbone propose exactement la même solution.
- Sans CVE, pas de score EPSS : le tri se fait avec le CVSS et la machine.
- Le CVSS est recalculé pour la version 3 uniquement.
