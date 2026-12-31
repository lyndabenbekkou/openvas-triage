# Monter le lab de démonstration

Ce guide décrit le lab qui sert de référence au rapport d'exemple : un scanner Greenbone Community Edition et une machine cible qui fait tourner plusieurs services volontairement vulnérables.

**Les cibles de ce lab sont réellement exploitables.** Elles ne doivent jamais être joignables depuis internet ni depuis un réseau de production. Tout se passe sur un réseau privé hôte de VirtualBox.

## Architecture

```mermaid
flowchart LR
  S["VM scanner<br/>Greenbone Community Edition<br/>192.168.56.5"]
  subgraph C["VM cibles, conteneurs Docker"]
    A["192.168.56.10<br/>Apache 2.4.49"]
    B["192.168.56.11<br/>Solr avec Log4j"]
    D["192.168.56.12<br/>Bash CGI"]
    E["192.168.56.13<br/>PHP-CGI"]
    F["192.168.56.21<br/>Tomcat avec AJP"]
  end
  S -- "scan sur le réseau privé hôte 192.168.56.0/24" --> C
```

Une seule VM porte toutes les cibles. Pour que le scanner voie plusieurs hôtes, on ajoute des adresses IP secondaires à son interface et chaque conteneur publie ses ports sur sa propre adresse.

## Ressources

| VM | Système | Mémoire | Processeurs | Disque |
|---|---|---|---|---|
| Scanner | Ubuntu Server 24.04 | 8 Go | 4 | 40 Go |
| Cibles | Debian 12 ou Ubuntu Server | 4 Go | 2 | 20 Go |

Greenbone est gourmand pendant la synchronisation des flux et pendant les scans. Avec moins de 8 Go, le scanner peut s'arrêter en cours de route.

Les deux VM ont une carte en NAT pour télécharger les images, et une carte sur le réseau privé hôte `vboxnet0` (192.168.56.0/24) pour le scan. Une fois les images téléchargées, la carte NAT de la VM cibles peut être désactivée.

## 1. Le scanner

Installer Docker sur la VM scanner, puis suivre le [guide officiel des conteneurs Greenbone](https://greenbone.github.io/docs/latest/22.4/container/index.html). Les étapes principales sont :

```
export DOWNLOAD_DIR=$HOME/greenbone-community-container && mkdir -p $DOWNLOAD_DIR
cd $DOWNLOAD_DIR
curl -f -O -L https://greenbone.github.io/docs/latest/_static/docker-compose.yml
docker compose -f $DOWNLOAD_DIR/docker-compose.yml pull
docker compose -f $DOWNLOAD_DIR/docker-compose.yml up -d
```

Changer ensuite le mot de passe de l'administrateur :

```
docker compose -f $DOWNLOAD_DIR/docker-compose.yml \
    exec -u gvmd gvmd gvmd --user=admin --new-password='un-mot-de-passe-solide'
```

L'interface web est disponible sur http://127.0.0.1:9392 depuis la VM. La première synchronisation des flux de tests prend souvent plus d'une heure : tant qu'elle n'est pas terminée, les scans ne trouvent presque rien. La page « Administration, Feed Status » indique son avancement.

Le guide officiel évolue avec les versions. En cas de différence avec ce qui précède, c'est lui qui fait foi.

## 2. Les cibles

Sur la VM cibles, installer Docker et Git, puis récupérer [vulhub](https://github.com/vulhub/vulhub), un recueil d'environnements vulnérables prêts à l'emploi :

```
git clone --depth 1 https://github.com/vulhub/vulhub.git
```

Ajouter les adresses secondaires avec le script fourni, en adaptant le nom de l'interface reliée au réseau privé hôte (`ip -br a` pour le trouver) :

```
sudo ./lab/ajouter-adresses.sh enp0s8
```

Chaque environnement vulhub se lance depuis son dossier avec `docker compose up -d`. Avant de le lancer, modifier la section `ports` de son fichier `docker-compose.yml` pour publier le port sur l'adresse voulue. Par exemple, pour Apache 2.4.49 :

```yaml
    ports:
      - "192.168.56.10:80:80"
```

| Adresse | Dossier vulhub | Faille principale |
|---|---|---|
| 192.168.56.10 | `httpd/CVE-2021-41773` | Apache 2.4.49, traversée de répertoire |
| 192.168.56.11 | `log4j/CVE-2021-44228` | Log4Shell dans Apache Solr |
| 192.168.56.12 | `bash/CVE-2014-6271` | Shellshock via un script CGI |
| 192.168.56.13 | `php/CVE-2012-1823` | PHP-CGI |
| 192.168.56.21 | `tomcat/CVE-2020-1938` | Ghostcat sur le connecteur AJP |

Les noms de dossiers correspondent à l'organisation de vulhub au moment de la rédaction. Si l'un d'eux a changé, une recherche par numéro de CVE dans le dépôt le retrouve.

Le rapport d'exemple contient aussi un poste d'administration (192.168.56.20) et une imprimante hors inventaire (192.168.56.30). Pour les reproduire, une VM Ubuntu avec OpenSSH suffit pour le premier, et le second illustre simplement un hôte découvert par le scan sans être déclaré dans l'inventaire.

## 3. Le scan

Dans l'interface Greenbone :

1. **Configuration, Targets** : créer une cible avec les adresses du lab, par exemple `192.168.56.10-13, 192.168.56.20-21, 192.168.56.30`, et la liste de ports « All IANA assigned TCP and UDP ».
2. **Scans, Tasks** : créer une tâche avec cette cible et la configuration « Full and fast ».
3. Lancer la tâche. Sur ce lab, comptez une à deux heures.

## 4. L'export

Une fois la tâche terminée :

1. **Scans, Reports** : ouvrir le rapport.
2. Retirer le filtre de pagination pour que l'export contienne tous les résultats, par exemple en remplaçant `rows=100` par `rows=-1` dans la barre de filtre.
3. Cliquer sur le bouton de téléchargement et choisir le format **XML**. Le format « CSV Results » est aussi accepté, mais il ne contient ni le vecteur CVSS ni la famille des tests.

Le fichier obtenu se passe directement à l'outil :

```
ovtriage analyser report-xxxx.xml --inventaire exemples/lab/inventaire.csv --sortie plan
```

## 5. Après les corrections

Relancer la même tâche après les corrections permet de vérifier que les actions ont réellement fermé les failles. Comparer les deux plans de remédiation montre ce qui reste à faire.

## Nettoyage

```
# dans chaque dossier vulhub utilisé
docker compose down -v
# puis
sudo ./lab/ajouter-adresses.sh enp0s8 --retirer
```
