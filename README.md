# openvas-triage

[![tests](https://github.com/lyndabenbekkou/openvas-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/lyndabenbekkou/openvas-triage/actions/workflows/tests.yml)

Outil en ligne de commande qui transforme un rapport de scan OpenVAS (Greenbone) en plan de remédiation priorisé. Chaque vulnérabilité est croisée avec le catalogue KEV de la CISA, le score EPSS de FIRST, son score CVSS et le contexte de l'hôte touché, puis les corrections sont regroupées en actions avec une échéance.

![Extrait du plan de remédiation généré sur le lab](docs/img/plan-remediation.png)

## Le problème

Un scan OpenVAS sur un petit réseau produit vite plusieurs centaines de résultats, triés par score CVSS. Ce tri pose deux problèmes.

D'abord, le CVSS mesure la gravité théorique d'une faille, pas la probabilité qu'elle soit utilisée. Une faille à 9,8 que personne n'exploite passe devant une faille à 5,3 qui sert tous les jours à des groupes de rançongiciel.

Ensuite, le scanner ne connaît pas le contexte. La même faille sur le site web exposé sur internet et sur une machine de test isolée apparaît avec la même sévérité.

openvas-triage répond à ces deux points en posant les questions dans cet ordre :

1. **La faille est-elle déjà exploitée ?** C'est ce que dit le catalogue KEV de la CISA.
2. **Sinon, va-t-elle probablement l'être ?** C'est ce que mesure EPSS, la probabilité d'exploitation dans les 30 jours.
3. **Sinon, à quel point est-elle grave ?** C'est là que le CVSS intervient.

À chaque étape, l'exposition et la criticité de l'hôte, décrites dans un simple fichier d'inventaire, font monter ou descendre la priorité. La méthode est détaillée dans [docs/methode.md](docs/methode.md).

## Ce que produit l'outil

Sur le rapport du lab fourni dans `exemples/`, 16 résultats de scan deviennent 12 actions :

| Priorité | Délai | Actions |
|---|---|---|
| P1 immédiate | 7 jours | 4 : Log4Shell, Apache 2.4.49 et 2.4.50, Ghostcat, Shellshock |
| P2 prioritaire | 30 jours | 3 : PHP-CGI sur un serveur isolé, Terrapin sur le poste d'administration, identifiants par défaut de Tomcat |
| P3 planifiée | 90 jours | 4 |
| P4 opportuniste | 180 jours | 1 |

Quelques exemples de décisions que le simple tri par CVSS aurait manquées :

* **Terrapin (CVSS 5,9) passe en P2,** devant une faille SSRF d'Apache cotée 8,2. Son score EPSS est plus élevé et il touche le poste qui administre tous les serveurs.
* **PHP-CGI est au catalogue KEV mais ne passe pas en P1,** parce que le serveur est isolé et en cours de décommissionnement. La raison est écrite dans le plan, ce qui permet de la contester.
* **Les deux failles d'Apache 2.4.49 et 2.4.50 forment une seule action,** puisqu'une seule mise à jour les corrige.
* **La faille SSRF d'Apache est marquée « à confirmer » :** Greenbone l'a détectée sur la seule foi de la bannière de version, avec une qualité de détection de 30 %.

Le plan est produit en quatre formats :

| Fichier | Usage |
|---|---|
| `plan-remediation.html` | Rapport autonome à ouvrir dans un navigateur ou à joindre à un courriel |
| `plan-remediation.md` | Même contenu, lisible dans GitHub, GitLab ou un wiki |
| `actions.csv` | Une ligne par action, prête à importer dans un outil de tickets |
| `plan-remediation.json` | Tout le détail, y compris les raisons de chaque décision, pour d'autres outils |

Le résultat complet sur le lab est dans [exemples/sortie](exemples/sortie).

## Installation

Python 3.11 ou plus récent. La seule dépendance est `defusedxml`, qui protège la lecture des rapports XML contre les attaques par entités.

```
git clone https://github.com/lyndabenbekkou/openvas-triage.git
cd openvas-triage
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Utilisation

### Essayer sans lab

Le dossier `exemples/lab` contient un rapport, un inventaire et des extraits figés des flux KEV et EPSS. La commande suivante fonctionne sans accès réseau :

```
ovtriage analyser exemples/lab/rapport-openvas.xml \
    --inventaire exemples/lab/inventaire.csv \
    --kev exemples/lab/kev-extrait.json \
    --epss exemples/lab/epss-extrait.csv \
    --sortie plan
```

### Sur un vrai scan

1. Exportez le rapport depuis Greenbone au format XML (ou « CSV Results »).
2. Décrivez vos hôtes dans un inventaire, sur le modèle de [exemples/lab/inventaire.csv](exemples/lab/inventaire.csv).
3. Lancez l'analyse. Le catalogue KEV et les scores EPSS sont téléchargés et gardés en cache 24 heures.

```
ovtriage analyser rapport.xml --inventaire inventaire.csv --sortie plan
```

Le guide [docs/lab.md](docs/lab.md) explique comment monter le lab de démonstration avec Greenbone Community Edition et des cibles vulnérables, puis exporter le rapport.

### Options utiles

| Option | Effet |
|---|---|
| `--politique fichier.toml` | Seuils et délais propres à l'organisation, sur le modèle de [config/politique.toml](config/politique.toml) |
| `--hors-ligne` | N'utiliser que le cache, sans accès réseau |
| `--formats md,csv` | Ne produire que certains formats |
| `--date-reference 2027-01-04` | Faire partir les échéances d'une autre date que la fin du scan |
| `--echec-si P1` | Code de retour 3 s'il existe une action P1, pour bloquer un pipeline d'intégration continue |
| `--garder-log` | Conserver les résultats de niveau « Log », écartés par défaut |

Deux commandes annexes :

```
ovtriage flux                     # met à jour le catalogue KEV en cache
ovtriage cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
9.8 (Critique)
```

## Organisation du code

```
src/ovtriage/
  parsers/        lecture des rapports Greenbone, XML et CSV
  feeds/          catalogue KEV et scores EPSS, avec cache local
  cvss.py         calcul du score de base CVSS 3.0 et 3.1
  inventory.py    exposition et criticité des hôtes
  policy.py       seuils et délais, chargés depuis un fichier TOML
  prioritize.py   règles de décision, avec la justification de chaque priorité
  remediation.py  regroupement en actions, échéances, vue par hôte
  report/         rapports Markdown, HTML, CSV et JSON
  cli.py          interface en ligne de commande
tests/            90 tests pytest, dont les valeurs de référence CVSS
```

Le traitement suit un enchaînement simple : lecture du rapport, enrichissement par les flux, décision, regroupement, mise en forme. Chaque étape est testée séparément.

```
make test     # tests
make lint     # ruff
make demo     # régénère exemples/sortie à partir du rapport du lab
```

## Limites connues

* **Le regroupement repose sur le texte de la solution.** Deux failles corrigées par la même mise à jour sont regroupées si Greenbone propose exactement la même solution. Si les versions cibles diffèrent, par exemple « 2.4.51 » et « 2.4.52 » pour Apache, les actions restent séparées, même si la plus récente corrige tout. La vue par hôte permet de les repérer.
* **EPSS ne couvre que les vulnérabilités qui ont une CVE.** Les défauts de configuration, comme les identifiants par défaut ou les protocoles obsolètes, sont classés sur leur seul CVSS et le contexte de l'hôte.
* **Le CVSS est recalculé uniquement pour les vecteurs 3.x.** Pour les vecteurs CVSS 2 et 4, le score fourni par le scanner est conservé.
* **Les échéances du catalogue KEV** s'imposent aux agences fédérales américaines et sont souvent déjà passées pour les entrées anciennes. Elles ne sont donc pas utilisées par défaut (option `echeance_kev`).
* **Le rapport d'exemple est reconstitué.** Il suit le format XML de Greenbone et correspond au lab décrit dans la documentation, mais les identifiants des tests sont fictifs. Les extraits KEV et EPSS sont figés à décembre 2026 : sur un vrai scan, l'outil utilise les flux du jour.

## Références

* CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
* FIRST, [Exploit Prediction Scoring System](https://www.first.org/epss/) et son [API](https://api.first.org/epss)
* FIRST, [CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document)
* Greenbone, [documentation de la Community Edition](https://greenbone.github.io/docs/latest/)

## Licence

MIT, voir [LICENSE](LICENSE).
