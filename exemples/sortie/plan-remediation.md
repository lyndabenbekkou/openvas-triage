# Plan de remédiation des vulnérabilités

Scan : **Lab vulnérabilités, réseau 192.168.56.0/24**, terminé le 18 décembre 2026.  
Rapport source : `rapport-openvas.xml`. Plan généré le 23 décembre 2026.

## Synthèse

13 vulnérabilités retenues sur 7 hôtes, regroupées en 12 actions.

| Priorité | Délai | Actions | Vulnérabilités |
|---|---|---|---|
| P1 Immédiate | 7 jours | 4 | 5 |
| P2 Prioritaire | 30 jours | 3 | 3 |
| P3 Planifiée | 90 jours | 4 | 4 |
| P4 Opportuniste | 180 jours | 1 | 1 |

6 vulnérabilités figurent au catalogue KEV de la CISA, dont 1 utilisée dans des campagnes de rançongiciel. Elles passent avant tout le reste.

1 hôte absent de l'inventaire : 192.168.56.30. L'exposition et la criticité ont été supposées par défaut.

1 résultat à confirmer, la qualité de détection étant faible.

Écartés : 3 résultats de niveau « Log ».

## Actions à mener

| Action | Priorité | Échéance | Correctif | Hôtes | KEV | EPSS max | CVSS max |
|---|---|---|---|---|---|---|---|
| [A01](#a01) | P1 | 2026-12-25 | Apache Solr Log4j RCE Vulnerability (Log4Shell) | 1 | oui, rançongiciel | 94 % | 10,0 |
| [A02](#a02) | P1 | 2026-12-25 | Apache HTTP Server 2.4.49 Path Traversal and Remote Code Execution Vulnerability (et 1 autre vulnérabilité) | 1 | oui | 94 % | 9,8 |
| [A03](#a03) | P1 | 2026-12-25 | Apache Tomcat AJP RCE Vulnerability (Ghostcat) | 1 | oui | 94 % | 9,8 |
| [A04](#a04) | P1 | 2026-12-25 | GNU Bash Environment Variable Handling Shell Remote Command Execution Vulnerability (Shellshock) | 1 | oui | 94 % | 9,8 |
| [A05](#a05) | P2 | 2027-01-17 | PHP-CGI Query String Parameter Handling Remote Code Execution Vulnerability | 1 | oui | 94 % | 7,5 |
| [A06](#a06) | P2 | 2027-01-17 | SSH Prefix Truncation Vulnerability (Terrapin Attack) | 1 | non | 16 % | 5,9 |
| [A07](#a07) | P2 | 2027-01-17 | Apache Tomcat Manager Default Credentials | 1 | non | n/d | 9,8 |
| [A08](#a08) | P3 | 2027-03-18 | OpenSSH Username Enumeration Vulnerability | 1 | non | 21 % | 5,3 |
| [A09](#a09) | P3 | 2027-03-18 | Apache HTTP Server < 2.4.52 mod_proxy SSRF Vulnerability | 1 | non | 8,1 % | 8,2 |
| [A10](#a10) | P3 | 2027-03-18 | SSL/TLS: Report Vulnerable Cipher Suites for HTTPS | 1 | non | 4,2 % | 7,5 |
| [A11](#a11) | P3 | 2027-03-18 | SNMP Agent Default Community Name (public) | 1 | non | 3,1 % | 7,5 |
| [A12](#a12) | P4 | 2027-06-16 | SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection | 1 | non | n/d | 4,3 |

## Détail des actions

### A01

**Apache Solr Log4j RCE Vulnerability (Log4Shell)**

* Priorité : P1 immédiate, à traiter avant le 25 décembre 2026
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update Apache Solr to version 8.11.1 or later, or upgrade the bundled Apache Log4j library to version 2.17.1 or later.
* CVE : CVE-2021-44228
* Responsable : Équipe applications

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.11 (app-recherche) | 8983/tcp | Apache Solr Log4j RCE Vulnerability (Log4Shell) | P1 | CVE-2021-44228 figure au catalogue KEV : la faille est exploitée en conditions réelles. Utilisée dans des campagnes de rançongiciel selon la CISA. Hôte réseau interne, criticité critique. |

### A02

**Apache HTTP Server 2.4.49 Path Traversal and Remote Code Execution Vulnerability (et 1 autre vulnérabilité)**

* Priorité : P1 immédiate, à traiter avant le 25 décembre 2026
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update to version 2.4.51 or later.
* CVE : CVE-2021-41773, CVE-2021-42013
* Responsable : Équipe web

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.10 (web-vitrine) | 80/tcp | Apache HTTP Server 2.4.49 Path Traversal and Remote Code Execution Vulnerability | P1 | CVE-2021-41773 figure au catalogue KEV : la faille est exploitée en conditions réelles. Hôte exposé sur internet, criticité haute. |
| 192.168.56.10 (web-vitrine) | 80/tcp | Apache HTTP Server 2.4.49 - 2.4.50 Path Traversal and Remote Code Execution Vulnerability | P1 | CVE-2021-42013 figure au catalogue KEV : la faille est exploitée en conditions réelles. Hôte exposé sur internet, criticité haute. |

### A03

**Apache Tomcat AJP RCE Vulnerability (Ghostcat)**

* Priorité : P1 immédiate, à traiter avant le 25 décembre 2026
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update to version 7.0.100, 8.5.51, 9.0.31 or later, or disable the AJP connector if it is not used.
* CVE : CVE-2020-1938
* Responsable : Équipe applications

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.21 (srv-tomcat) | 8009/tcp | Apache Tomcat AJP RCE Vulnerability (Ghostcat) | P1 | CVE-2020-1938 figure au catalogue KEV : la faille est exploitée en conditions réelles. Hôte réseau interne, criticité haute. |

### A04

**GNU Bash Environment Variable Handling Shell Remote Command Execution Vulnerability (Shellshock)**

* Priorité : P1 immédiate, à traiter avant le 25 décembre 2026
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update GNU Bash to a version that fixes CVE-2014-6271 and CVE-2014-7169.
* CVE : CVE-2014-6271
* Responsable : Équipe infrastructure

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.12 (srv-cgi) | 8080/tcp | GNU Bash Environment Variable Handling Shell Remote Command Execution Vulnerability (Shellshock) | P1 | CVE-2014-6271 figure au catalogue KEV : la faille est exploitée en conditions réelles. Hôte réseau interne, criticité moyenne. |

### A05

**PHP-CGI Query String Parameter Handling Remote Code Execution Vulnerability**

* Priorité : P2 prioritaire, à traiter avant le 17 janvier 2027
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update PHP to version 5.3.13, 5.4.3 or later.
* CVE : CVE-2012-1823
* Responsable : Équipe applications

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.13 (srv-php-ancien) | 80/tcp | PHP-CGI Query String Parameter Handling Remote Code Execution Vulnerability | P2 | CVE-2012-1823 figure au catalogue KEV : la faille est exploitée en conditions réelles. Ramenée en P2 car hôte isolé, criticité basse. |

### A06

**SSH Prefix Truncation Vulnerability (Terrapin Attack)**

* Priorité : P2 prioritaire, à traiter avant le 17 janvier 2027
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update OpenSSH to version 9.6 or later, or disable the ChaCha20-Poly1305 cipher and the Encrypt-then-MAC modes.
* CVE : CVE-2023-48795
* Responsable : Équipe infrastructure

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.20 (poste-admin) | 22/tcp | SSH Prefix Truncation Vulnerability (Terrapin Attack) | P2 | EPSS de 16% pour CVE-2023-48795 : exploitation possible. Hôte réseau interne, criticité haute. |

### A07

**Apache Tomcat Manager Default Credentials**

* Priorité : P2 prioritaire, à traiter avant le 17 janvier 2027
* Type de correctif : Contournement
* Correctif proposé par le scanner : Change the password of the manager account or remove the account if it is not needed.
* Responsable : Équipe applications

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.21 (srv-tomcat) | 8080/tcp | Apache Tomcat Manager Default Credentials | P2 | Aucun signal d'exploitation disponible (pas de CVE ou pas de score EPSS). CVSS critique (9.8). Hôte réseau interne, criticité haute. |

### A08

**OpenSSH Username Enumeration Vulnerability**

* Priorité : P3 planifiée, à traiter avant le 18 mars 2027
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update to version 7.8 or later.
* CVE : CVE-2018-15473
* Responsable : Équipe infrastructure

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.12 (srv-cgi) | 22/tcp | OpenSSH Username Enumeration Vulnerability | P3 | EPSS de 21% pour CVE-2018-15473 : exploitation possible. P3 car hôte réseau interne, criticité moyenne. |

### A09

**Apache HTTP Server < 2.4.52 mod_proxy SSRF Vulnerability**

* Priorité : P3 planifiée, à traiter avant le 18 mars 2027
* Type de correctif : Correctif éditeur
* Correctif proposé par le scanner : Update to version 2.4.52 or later.
* CVE : CVE-2021-44224
* Responsable : Équipe web
* À confirmer : au moins un résultat a une qualité de détection faible

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.10 (web-vitrine) | 80/tcp | Apache HTTP Server < 2.4.52 mod_proxy SSRF Vulnerability | P3 | EPSS faible (8.1%), aucun signal d'exploitation. CVSS haut (8.2). Qualité de détection de 30 %, sous le seuil de 70 % : à confirmer avant correction. |

### A10

**SSL/TLS: Report Vulnerable Cipher Suites for HTTPS**

* Priorité : P3 planifiée, à traiter avant le 18 mars 2027
* Type de correctif : Atténuation
* Correctif proposé par le scanner : Disable the 64-bit block ciphers (3DES) in the TLS configuration of the web server.
* CVE : CVE-2016-2183
* Responsable : Équipe web

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.10 (web-vitrine) | 443/tcp | SSL/TLS: Report Vulnerable Cipher Suites for HTTPS | P3 | EPSS faible (4.2%), aucun signal d'exploitation. CVSS haut (7.5). |

### A11

**SNMP Agent Default Community Name (public)**

* Priorité : P3 planifiée, à traiter avant le 18 mars 2027
* Type de correctif : Contournement
* Correctif proposé par le scanner : Disable the SNMP service if it is not used, or replace the default community string with a strong value.
* CVE : CVE-1999-0517

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.30 | 161/udp | SNMP Agent Default Community Name (public) | P3 | EPSS faible (3.1%), aucun signal d'exploitation. CVSS haut (7.5). Hôte absent de l'inventaire, exposition et criticité supposées par défaut. |

### A12

**SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection**

* Priorité : P4 opportuniste, à traiter avant le 16 juin 2027
* Type de correctif : Atténuation
* Correctif proposé par le scanner : Disable TLSv1.0 and TLSv1.1 and enable TLSv1.2 or later.
* Responsable : Équipe infrastructure

| Hôte | Port | Vulnérabilité | Priorité | Justification |
|---|---|---|---|---|
| 192.168.56.20 (poste-admin) | 8443/tcp | SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection | P4 | Aucun signal d'exploitation disponible (pas de CVE ou pas de score EPSS). CVSS moyen (4.3). |

## Vue par hôte

| Hôte | Nom | Exposition | Criticité | P1 | P2 | P3 | P4 | Actions |
|---|---|---|---|---|---|---|---|---|
| 192.168.56.10 | web-vitrine | exposé sur internet | haute | 2 | 0 | 2 | 0 | A02, A09, A10 |
| 192.168.56.21 | srv-tomcat | réseau interne | haute | 1 | 1 | 0 | 0 | A03, A07 |
| 192.168.56.11 | app-recherche | réseau interne | critique | 1 | 0 | 0 | 0 | A01 |
| 192.168.56.12 | srv-cgi | réseau interne | moyenne | 1 | 0 | 1 | 0 | A04, A08 |
| 192.168.56.13 | srv-php-ancien | isolé | basse | 0 | 1 | 0 | 0 | A05 |
| 192.168.56.20 | poste-admin | réseau interne | haute | 0 | 1 | 0 | 1 | A06, A12 |
| 192.168.56.30 |  (hors inventaire) | réseau interne | moyenne | 0 | 0 | 1 | 0 | A11 |

## Sources et paramètres

* Catalogue KEV : version 2026.12.18, 6 entrées
* Scores EPSS : données du 2026-12-18
* Inventaire : 6 hôtes déclarés
* Politique : politique par défaut. Seuils EPSS 10 % et 50 %, seuils CVSS 4,0, 7,0 et 9,0, QoD minimale 70 %

Les échéances sont calculées à partir de la date de fin du scan. Le correctif indiqué est celui que propose Greenbone : il doit être validé par l'équipe qui exploite le système avant d'être appliqué.
