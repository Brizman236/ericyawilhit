---
title: "AWS Infrastructure as Code : Déployer TechSahel avec Terraform"
date: 2026-10-27T00:00:00Z
draft: false
tags: ["AWS", "Cloud Engineering", "Terraform", "EC2", "Amazon RDS", "Amazon S3", "IAM"]
description: "Déploiement d'une application web sur AWS avec Terraform : conception du réseau, hébergement sur EC2, base PostgreSQL sur RDS, stockage des images sur S3 et gestion des permissions et des secrets."
showToc: true
TocOpen: false
cover:
  image: "/images/techsahel.cover.fr.png"
  relative: false
---
# 1. Introduction — Du workload applicatif au cloud

TechSahel est une PME sénégalaise fictive spécialisée dans la vente de solutions informatiques. Pour présenter son catalogue de produits et permettre à ses clients de demander des devis, l'entreprise dispose d'une application web qu'elle souhaite rendre accessible depuis Internet.

L'objectif de ce projet est de déployer cette application sur AWS en construisant une infrastructure capable d'héberger le workload, de gérer ses dépendances et de contrôler les communications entre ses différents composants.

Au-delà du déploiement de l'application, ce projet constitue une mise en pratique de plusieurs compétences en Cloud Engineering :

- **Conception réseau :** construire un VPC, organiser les sous-réseaux, configurer les tables de routage et permettre l'accès à Internet selon les besoins des ressources.
    
- **Intégration de services cloud :** faire interagir une instance EC2, une base de données Amazon RDS, un bucket Amazon S3 et les services AWS de gestion de configuration et de secrets.
    
- **Déploiement applicatif :** organiser l'exécution de l'application sur EC2, gérer son cycle de vie avec systemd et exposer le service web à travers Nginx.
    
- **Gestion des identités et des permissions :** utiliser IAM pour autoriser les interactions nécessaires avec les services AWS et appliquer le principe du moindre privilège.
    
- **Validation du workload :** vérifier que les fonctionnalités de l'application et ses dépendances fonctionnent correctement après le déploiement.
    

Le projet est volontairement centré sur un workload applicatif de taille modeste. L'objectif n'est pas de construire une infrastructure d'entreprise hautement disponible, mais de comprendre comment concevoir, déployer et sécuriser les composants nécessaires au fonctionnement d'une application web dans le cloud.

___
#### Ressources du projet

- **Code de l’infrastructure :** [TechSahel Infrastructure — Terraform](https://github.com/Brizman236/techsahel-infrastructure)
    
- **Code de l’application :** [TechSahel Product Catalog](https://github.com/Brizman236/lab_aws_deploy_web_app_source_code)
    

___
# 2. Le workload — Comprendre ce que nous déployons

Avant de concevoir l'infrastructure, il est nécessaire de comprendre les fonctionnalités de l'application et les données qu'elle manipule. Ces éléments déterminent les besoins de stockage, les interactions entre les composants et les contrôles à mettre en place.

L'application TechSahel propose quatre fonctionnalités principales :

- **Catalogue de produits :** consulter les produits proposés par l'entreprise.
    
- **Recherche :** retrouver des produits selon différents critères.
    
- **Fiches produits :** consulter les informations détaillées d'un produit, notamment sa description, son prix et son image.
    
- **Demandes de devis :** transmettre une demande de renseignement concernant un produit ou, plus généralement, les services de l'entreprise.
    

Ces fonctionnalités impliquent plusieurs catégories de données :

- **Catégories :** organisent les produits en groupes cohérents.
    
- **Produits :** contiennent les informations descriptives et commerciales nécessaires à l'affichage du catalogue.
    
- **Demandes de devis :** conservent les messages transmis par les visiteurs et leur association éventuelle avec un produit.
    
- **Images des produits :** constituent des fichiers statiques utilisés par les pages du catalogue.
    

Les catégories, les produits et les demandes de devis présentent des relations structurées. Un produit appartient à une catégorie, tandis qu'une demande de devis peut être associée à un produit sans que cette association soit obligatoire. Ces relations justifient l'utilisation d'une base de données relationnelle, dans laquelle les contraintes et les clés étrangères permettent de maintenir la cohérence des données.

Les images, en revanche, ne nécessitent pas d'être stockées sous forme de données binaires dans la base. Elles peuvent être conservées dans un stockage objet, tandis que la base de données contient uniquement leur référence.

Cette distinction entre données relationnelles et fichiers statiques oriente directement le choix des services AWS : Amazon RDS pour les données structurées et Amazon S3 pour les images. Elle permet également de limiter les responsabilités de chaque composant.

Le périmètre fonctionnel reste volontairement simple : l'application ne gère ni comptes clients, ni authentification des visiteurs, ni panier, ni paiement en ligne. Elle sert de catalogue et de point d'entrée pour les demandes de devis.

# 3. Concevoir l'architecture — Séparer les responsabilités

L'architecture de TechSahel repose sur la séparation des responsabilités entre les composants applicatifs, les services de stockage et les mécanismes de configuration et de contrôle des accès.

Cette séparation permet de répondre aux besoins du workload sans concentrer toutes les fonctions sur un même serveur. Elle facilite également la compréhension des dépendances de l'application et laisse la possibilité de faire évoluer certains composants indépendamment.


## 3.1. Topologie de l'infrastructure AWS

La topologie ci-dessous représente l'organisation des ressources AWS déployées pour héberger TechSahel. Elle met en évidence les frontières réseau, le placement des composants et les principaux flux nécessaires au fonctionnement de l'application.

Elle permet notamment de distinguer le point d'entrée public, où les requêtes HTTP sont reçues par Nginx sur EC2, des ressources de données qui restent accessibles au sein du réseau privé. Elle illustre également la séparation entre les données relationnelles, les images des produits et les mécanismes de gestion de la configuration et des secrets.

![](/images/techsahel-infrastructure.fr.png)

## 3.2. Séparation des responsabilités applicatives et des données

L'application Flask est exécutée sur une instance Amazon EC2. Cette instance héberge la logique applicative et traite les requêtes reçues par le serveur web.

Les données métier sont externalisées vers Amazon RDS for PostgreSQL. L'application utilise cette base pour lire les produits et les catégories, ainsi que pour enregistrer les demandes de devis. Cette séparation évite de faire dépendre la persistance des données du cycle de vie de l'instance EC2.

Les images des produits sont conservées dans Amazon S3. La base de données ne stocke que les références nécessaires à leur affichage. Les images sont ensuite servies depuis leurs URL S3, selon les règles d'accès définies pour les objets concernés.

Enfin, la configuration et les secrets sont gérés séparément du code applicatif. AWS Systems Manager Parameter Store contient les paramètres de fonctionnement de l'application, tandis qu'AWS Secrets Manager conserve les informations sensibles nécessaires à son exécution, notamment les identifiants de connexion à la base de données et la clé secrète Flask.

Cette organisation évite d'intégrer directement les paramètres propres à l'environnement de production et les secrets dans le code source. Elle permet de faire évoluer la configuration sans devoir modifier la logique métier de l'application.

## 3.3. Segmentation réseau et contrôle des communications

L'infrastructure est déployée dans un VPC AWS afin de définir un espace réseau isolé et de contrôler les communications entre les composants.

Le VPC comprend trois sous-réseaux : un sous-réseau public destiné à l'instance EC2 et deux sous-réseaux privés utilisés pour le placement de la base de données et son DB subnet group.

Le sous-réseau public dispose d'une route vers une Internet Gateway. L'instance EC2 reçoit une adresse IPv4 publique qui permet aux visiteurs d'accéder à l'application depuis Internet. Cette adresse est attribuée automatiquement et peut changer selon le cycle de vie de l'instance.

La base Amazon RDS est placée dans les sous-réseaux privés et n'est pas directement exposée à Internet. Ses communications avec l'application passent par le réseau privé du VPC.

Deux Security Groups encadrent les flux principaux :

- **Security Group de l'instance EC2 :** autorise le trafic HTTP entrant sur le port 80 depuis Internet. Gunicorn écoute uniquement sur l'adresse locale `127.0.0.1:8000`, de sorte que les requêtes externes passent par Nginx plutôt que d'accéder directement au serveur applicatif.
    
- **Security Group de la base RDS :** autorise le trafic PostgreSQL entrant sur le port 5432 uniquement depuis le Security Group de l'instance EC2.
    

Cette segmentation réduit l'exposition directe de la base de données et limite les chemins de communication nécessaires au fonctionnement du workload. Elle ne rend pas l'infrastructure invulnérable, mais contribue à réduire sa surface d'attaque.

## 3.4. Gestion des identités et des permissions

Le contrôle des accès repose sur plusieurs identités distinctes, chacune intervenant dans un périmètre particulier.

Pour les interactions avec les services AWS, un rôle IAM est associé à un instance profile attaché à EC2. Ce rôle autorise l'application à récupérer les paramètres nécessaires depuis Parameter Store et les secrets depuis Secrets Manager. Les permissions sont limitées aux actions et aux ressources requises par le workload, sans intégrer de clés d'accès AWS permanentes dans le code.

L'accès à la base de données utilise un compte PostgreSQL dédié à l'application. Ses permissions sont limitées aux opérations nécessaires sur les données métier : lecture des produits et des catégories, ainsi qu'enregistrement des demandes de devis. Les informations d'authentification correspondantes sont conservées dans Secrets Manager.

Au niveau du système d'exploitation, l'application est exécutée sous un compte de service Linux dédié, nommé `techsahel`. Ce compte est distinct de l'utilisateur administratif utilisé pour les opérations de maintenance. Le processus applicatif s'exécute ainsi avec des permissions locales limitées à ce dont il a besoin pour lire les fichiers de l'application et exécuter le service.

Enfin, le bucket S3 permet la lecture publique des images destinées aux visiteurs, selon la politique d'accès définie pour les objets concernés. Cette exposition est distincte des permissions IAM accordées à l'instance EC2 : le rôle de l'instance n'a pas besoin d'un accès S3 en lecture pour construire les URL publiques des images si celles-ci sont directement servies depuis le bucket.

L'ensemble de ces choix vise à éviter qu'une seule identité dispose de tous les accès. Les permissions réseau, les permissions AWS, les droits sur la base de données et les permissions locales Linux constituent des contrôles complémentaires, chacun adapté à son propre périmètre.

## 4. Limites rencontrées et compromis techniques

Le déploiement de TechSahel m'a permis de constater qu'une architecture cloud ne se résume pas à assembler des services. Chaque choix implique des avantages, des contraintes et parfois des risques qu'il faut accepter, atténuer ou reporter en fonction des objectifs du projet.

L'objectif était de déployer un workload fonctionnel, de comprendre les mécanismes qui relient ses composants et de mettre en pratique les fondamentaux du Cloud Engineering. Il ne s'agissait pas de construire dès le départ une plateforme de production hautement disponible.

### 4.1. Disponibilité et tolérance aux pannes

L'application repose sur une seule instance EC2 et une instance Amazon RDS configurée en Single-AZ. Cette architecture permet de séparer le calcul de la base de données tout en conservant une infrastructure relativement simple.

Cependant, elle présente un point de défaillance potentiel à chaque niveau. Si l'instance EC2 devient indisponible, l'application ne peut plus répondre aux visiteurs. Si la base de données devient inaccessible, les fonctionnalités qui dépendent des données ne peuvent plus fonctionner normalement.

La présence de deux sous-réseaux privés dans le groupe de sous-réseaux RDS ne signifie pas que la base de données est déployée sur plusieurs zones de disponibilité. Le nombre de sous-réseaux disponibles pour RDS et le mode de déploiement effectif de la base de données sont deux notions distinctes.

Pour ce projet, j'ai accepté cette limite afin de conserver une architecture simple. Une évolution vers une architecture plus résiliente pourrait inclure une configuration Multi-AZ pour RDS, ainsi qu'un mécanisme de remplacement ou de redémarrage automatisé du serveur applicatif.

Ces améliorations ne sont toutefois pas interchangeables : la haute disponibilité de la base de données ne garantit pas, à elle seule, la disponibilité de l'application.

### 4.2. Exposition publique et absence de nom de domaine

L'application est accessible via une adresse IPv4 publique attribuée automatiquement à l'instance EC2. Nginx reçoit les requêtes HTTP sur le port 80 et les transmet à Gunicorn, qui écoute uniquement sur l'interface locale, à l'adresse `127.0.0.1:8000`.

Cette configuration limite l'exposition directe du serveur applicatif : le port 8000 n'est pas ouvert à Internet, et les visiteurs passent par Nginx.

Cependant, l'utilisation d'une adresse IPv4 publique dynamique présente une limite opérationnelle. Cette adresse peut changer lorsque l'instance est arrêtée puis redémarrée. En outre, l'application ne dispose actuellement ni d'un nom de domaine personnalisé ni d'une configuration HTTPS.
../../Images/topologie_techsahel_aws.png
Le choix de conserver cette configuration permet de limiter le périmètre du projet. Il ne signifie pas que HTTP constitue une solution adaptée à une mise en production exposant des utilisateurs réels.

Une prochaine évolution pourrait associer un nom de domaine, une adresse IP stable si nécessaire et un certificat TLS, afin de chiffrer les communications entre les visiteurs et le serveur.

### 4.3. Gestion des images et exposition du stockage objet

Les images des produits sont hébergées dans Amazon S3, tandis que la base de données conserve leurs références. Cette séparation évite de stocker les fichiers binaires directement dans PostgreSQL et permet à l'application de construire les URL des images à partir d'une configuration.

Dans l'implémentation actuelle, les images sont accessibles publiquement depuis S3. L'application n'a donc pas besoin de récupérer elle-même chaque fichier avec son rôle IAM pour les afficher aux visiteurs.

Ce choix simplifie le fonctionnement du catalogue, mais il implique de contrôler précisément les objets exposés publiquement. Le caractère public des images ne doit pas conduire à rendre accessibles des fichiers qui n'ont pas vocation à être diffusés.

Une évolution possible consisterait à placer les images derrière Amazon CloudFront, voire à utiliser un accès privé au bucket lorsque les besoins le justifient. Le choix dépendrait notamment des exigences de diffusion, du volume de trafic et du niveau de contrôle souhaité.

### 4.4. Observabilité et réponse aux incidents

L'application dispose de journaux, d'un endpoint `/health` et de contrôles permettant de vérifier son fonctionnement ainsi que l'accessibilité de la base de données. Ces mécanismes facilitent les vérifications après déploiement et les premières opérations de diagnostic.

Ils ne constituent toutefois pas une stratégie complète d'observabilité. Un endpoint de santé peut confirmer qu'un service répond au moment du test, mais il ne permet pas à lui seul de détecter toutes les dégradations, de conserver un historique des performances ou de déclencher une intervention en cas d'incident.

Pour ce workload, je n'ai pas considéré nécessaire d'ajouter immédiatement un SIEM ou une plateforme EDR dédiée. Ce choix relève du périmètre du projet et non d'une absence de risque : même un catalogue public peut subir des tentatives d'exploitation, des abus de formulaire ou des interruptions de service.

Dans une infrastructure d'entreprise comprenant plusieurs serveurs, identités, applications et sources de journaux, des mécanismes centralisés de supervision et de détection deviendraient plus pertinents. Une évolution de TechSahel pourrait commencer par des métriques, des alertes et une centralisation des journaux adaptées aux besoins réels du workload.

### 4.5. Automatisation et reproductibilité de l'infrastructure

Le déploiement m'a permis de configurer et de relier plusieurs services AWS : VPC, sous-réseaux, groupes de sécurité, EC2, RDS, S3, IAM, Systems Manager Parameter Store et Secrets Manager.

Cependant, la réussite d'un déploiement ne garantit pas que celui-ci puisse être reproduit facilement. Lorsque des ressources et des configurations sont créées ou modifiées manuellement, une partie de la connaissance nécessaire à leur reconstruction peut rester dans l'historique des opérations plutôt que dans un code versionné.

C'est notamment pour cette raison que l'infrastructure Terraform doit faire partie des livrables du projet. L'objectif est de décrire les ressources, leurs dépendances et leurs paramètres dans des fichiers versionnés, afin de rendre les changements plus lisibles et les déploiements plus reproductibles.

Il faut néanmoins distinguer deux étapes : une infrastructure déjà déployée et vérifiée manuellement, et sa formalisation ultérieure dans Terraform. La présence future de fichiers Terraform dans le dépôt ne signifie pas, à elle seule, que l'infrastructure existante a été créée par Terraform.

## 7. Validation du déploiement

Après le déploiement de l'infrastructure avec Terraform et la configuration de l'instance EC2, j'ai effectué une série de vérifications afin de confirmer que les différents composants fonctionnaient ensemble et que l'application répondait aux besoins définis.

La validation a porté sur trois aspects : le fonctionnement de l'application, la communication entre ses composants et l'exposition réseau du service.

### 7.1. Validation fonctionnelle

Les principales fonctionnalités ont été testées depuis le navigateur : affichage de la page d'accueil, consultation du catalogue, recherche de produits, accès aux fiches détaillées et soumission d'une demande de devis.

Ces vérifications ont confirmé que l'application était accessible depuis Internet et que les parcours essentiels étaient opérationnels.

![](/images/Pasted%20image%2020261027134442.png)
_Figure 1 — Interface publique de TechSahel après le déploiement sur AWS._

![](/images/Pasted%20image%2020261027134515.png)
_Figure 2 — Vérification d'une fonctionnalité métier de l'application._

### 7.2. Validation de l'infrastructure et de la communication entre les composants

L'application repose sur plusieurs services ayant des responsabilités distinctes : EC2 héberge le serveur applicatif, RDS conserve les données relationnelles et S3 fournit les images des produits. Parameter Store et Secrets Manager fournissent respectivement la configuration et les secrets nécessaires à l'exécution.

Le bon fonctionnement du catalogue et l'accès aux données ont permis de vérifier que ces composants étaient correctement intégrés dans le scénario testé.

L'endpoint `/health` a également été interrogé. Il a retourné un statut HTTP 200 et une réponse JSON indiquant que l'application et la base de données étaient disponibles au moment du contrôle.

![](/images/Pasted%20image%2020261027134615.png)

### 7.3. Vérification de l'exposition réseau

J'ai également vérifié le chemin d'accès à l'application. Les requêtes HTTP publiques arrivent sur Nginx, qui transmet les requêtes à Gunicorn sur l'interface locale de l'instance EC2.

Le port 8000 n'étant pas ouvert dans le groupe de sécurité de l'instance, il n'est pas directement accessible depuis Internet. Cette vérification permet de confirmer que l'accès public passe par le point d'entrée prévu, sur le port 80.

![](/images/Pasted%20image%2020261027134729.png)
_Figure 4 — Vérification de l'exposition réseau : accès via le point d'entrée public et absence d'accès direct au port applicatif._

### 7.4. Bilan de validation

Les vérifications réalisées ont confirmé que les fonctionnalités principales étaient opérationnelles et que les composants nécessaires au fonctionnement du workload communiquaient correctement dans les conditions testées.

Ces résultats valident le scénario de déploiement réalisé. Ils ne démontrent toutefois pas la haute disponibilité, la capacité à supporter une forte charge ou l'absence de vulnérabilités. Ces aspects nécessiteraient des tests spécifiques supplémentaires.

### 4.6. Un périmètre volontairement limité

Enfin, TechSahel reste une application monolithique exécutée sur une seule instance EC2. Elle ne possède ni système de comptes clients, ni panier, ni paiement en ligne. Les visiteurs peuvent consulter le catalogue et transmettre des demandes de devis.

Cette simplicité est intentionnelle. Elle permet de concentrer l'effort sur le déploiement, la segmentation réseau, les identités techniques, la configuration externalisée, la gestion des secrets et les relations entre les services cloud.

Le projet ne cherche donc pas à démontrer toutes les capacités d'AWS. Il cherche à montrer comment un workload applicatif relativement simple peut être déployé en tenant compte de responsabilités distinctes, de contraintes concrètes et de choix techniques explicitables.

Les améliorations possibles doivent être évaluées selon les besoins futurs : disponibilité attendue, exposition des données, volume de trafic, exigences de sécurité et coût d'exploitation. Elles ne constituent pas toutes des prérequis à l'objectif pédagogique initial.


## Conclusion — Du déploiement à la compréhension du workload

Le projet TechSahel m'a permis de mettre en pratique les fondamentaux du Cloud Engineering à travers le déploiement d'un workload applicatif réel dans sa structure, bien que fictif dans son contexte métier.

Au-delà de la mise en ligne du catalogue, ce projet m'a amené à travailler sur la segmentation réseau, la gestion des identités et des permissions, la séparation des données et des assets, l'externalisation de la configuration, la gestion des secrets et le déploiement d'une application sur EC2. L'utilisation de Terraform a permis de décrire l'infrastructure sous forme de code, tandis que la configuration de l'instance a nécessité des interventions manuelles.

Cette expérience m'a surtout appris qu'un workload fonctionnel ne suffit pas à démontrer la qualité d'une architecture. Il faut également comprendre les communications entre ses composants, les permissions accordées, les limites de disponibilité et les conséquences des choix effectués.

TechSahel ne constitue pas une architecture hautement disponible ni une plateforme prête à répondre à toutes les exigences d'un environnement de production. Il représente plutôt une base fonctionnelle dont les décisions techniques peuvent être expliquées, les limites identifiées et les évolutions envisagées.

L'objectif de ce projet n'était pas de mobiliser le plus grand nombre possible de services AWS, mais de comprendre comment les assembler de manière cohérente pour répondre aux besoins d'un workload.

C'est cette démarche que je souhaite poursuivre : construire, observer, comprendre les mécanismes en jeu et améliorer progressivement les architectures à partir de besoins concrets.