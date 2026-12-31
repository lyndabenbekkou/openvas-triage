# Méthode de priorisation

## Pourquoi ne pas trier par CVSS

Le CVSS répond à la question « si cette faille est exploitée, à quel point est-ce grave ? ». Il ne dit rien de la probabilité que quelqu'un l'exploite. Or une petite partie seulement des vulnérabilités publiées fait l'objet d'une exploitation réelle. Trier un rapport de scan par CVSS revient donc à traiter en premier beaucoup de failles qui ne seront jamais utilisées, pendant que des failles moyennes mais activement exploitées attendent leur tour.

Deux sources publiques permettent de corriger ce biais :

* **Le catalogue KEV de la CISA** recense les vulnérabilités dont l'exploitation a été constatée. Une entrée signifie « cette faille est utilisée en ce moment ». Le catalogue précise aussi si la faille a servi dans des campagnes de rançongiciel.
* **EPSS**, publié chaque jour par FIRST, estime la probabilité qu'une CVE soit exploitée dans les 30 jours suivants. Le score va de 0 à 1 et s'accompagne d'un centile.

Les deux sources se complètent. KEV constate un fait, EPSS fait une prévision. KEV est très fiable mais ne couvre que quelques milliers de CVE. EPSS couvre presque toutes les CVE publiées, mais reste une estimation.

## Règles de décision

Les règles sont volontairement simples et lisibles, à la manière d'un arbre de décision. Un score pondéré unique aurait été plus difficile à expliquer à l'équipe qui doit corriger, et plus difficile à contester.

L'hôte est décrit par deux attributs, tirés de l'inventaire :

* **l'exposition** : `internet`, `interne` ou `isole` ;
* **la criticité** : `critique`, `haute`, `moyenne` ou `basse`.

Les règles s'appliquent dans l'ordre, la première qui correspond l'emporte.

| Étape | Condition | Priorité |
|---|---|---|
| 1 | Au catalogue KEV, hôte isolé de criticité moyenne ou basse | P2 |
| 1 | Au catalogue KEV, dans tous les autres cas | P1 |
| 2 | EPSS au-dessus du seuil haut (50 %), hôte exposé sur internet ou critique | P1 |
| 2 | EPSS au-dessus du seuil haut, autres hôtes | P2 |
| 3 | EPSS au-dessus du seuil moyen (10 %), hôte exposé ou de criticité haute ou critique | P2 |
| 3 | EPSS au-dessus du seuil moyen, autres hôtes | P3 |
| 4 | CVSS critique (9 ou plus), hôte exposé ou de criticité haute ou critique | P2 |
| 4 | CVSS critique, autres hôtes | P3 |
| 5 | CVSS haut (7 à 8,9) | P3 |
| 6 | CVSS moyen (4 à 6,9), hôte exposé sur internet | P3 |
| 6 | CVSS moyen, autres hôtes | P4 |
| 7 | CVSS faible | P4 |

Quand un résultat porte plusieurs CVE, il suffit qu'une seule soit au catalogue KEV, et le score EPSS retenu est le plus élevé.

Quelques choix méritent une explication :

* **Une faille du catalogue KEV ne descend jamais sous P2.** Même sur un serveur isolé, une faille exploitée reste un point d'appui pour un attaquant déjà présent sur le réseau.
* **Un CVSS seul, même critique, ne mène jamais en P1.** Sans signal d'exploitation, rien ne justifie de mobiliser une équipe en urgence. La faille reste prioritaire sur un hôte exposé ou important.
* **Une faille moyenne sur un hôte exposé reste en P3, pas en P4.** Ce qui est visible depuis internet est scanné en permanence.

## Délais

| Priorité | Délai par défaut | Ce que cela veut dire |
|---|---|---|
| P1 | 7 jours | Correction ou mesure de contournement immédiate, éventuellement hors fenêtre de maintenance |
| P2 | 30 jours | Prochaine fenêtre de maintenance |
| P3 | 90 jours | Planification dans le cycle normal de mises à jour |
| P4 | 180 jours | À l'occasion d'une autre intervention ou d'un renouvellement |

Les délais partent de la fin du scan, pas de la date de génération du plan. Une faille connue depuis une semaine n'a pas droit à une semaine de plus parce que le rapport a été traité en retard.

## Qualité de détection

Greenbone associe à chaque résultat une qualité de détection (QoD). Une faille confirmée par un test actif a une QoD proche de 100 %. Une faille déduite de la seule bannière d'un service tombe à 30 %, parce que beaucoup de distributions corrigent les failles sans changer le numéro de version affiché.

Les résultats sous le seuil (70 % par défaut, comme le filtre standard de Greenbone) ne sont pas écartés : ils restent dans le plan avec leur priorité, mais sont marqués « à confirmer ». Écarter une vraie faille fait plus de dégâts que vérifier un faux positif.

## Hôtes absents de l'inventaire

Un hôte inconnu est traité comme interne, de criticité moyenne, et signalé dans le rapport. Ce n'est pas l'hypothèse la plus prudente, mais c'est la plus honnête : supposer « critique » par défaut ferait remonter tout le parc non inventorié en tête de liste et noierait les vraies urgences. Le bon traitement est de compléter l'inventaire, et le rapport le rappelle.

## Personnaliser la politique

Tous les seuils et délais sont dans un fichier TOML commenté, [config/politique.toml](../config/politique.toml). Une organisation qui a peu de moyens peut par exemple relever le seuil EPSS moyen à 20 % pour réduire le nombre d'actions P2, ou une organisation soumise à des exigences fortes peut ramener le délai P1 à 72 heures.

## Ce que l'outil ne fait pas

L'outil aide à décider dans quel ordre corriger. Il ne remplace pas :

* la validation du correctif par l'équipe qui exploite le système, puisque la solution proposée vient du scanner ;
* l'analyse des faux positifs, que l'on déclare de préférence dans Greenbone pour qu'ils disparaissent des scans suivants ;
* la vérification après correction, qui passe par un nouveau scan.
