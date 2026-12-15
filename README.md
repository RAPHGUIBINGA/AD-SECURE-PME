# AD-SECURE PME

## Projet de sécurisation Active Directory - Windows Server 2022

## 1. Présentation

AD-SECURE PME est un laboratoire pédagogique consacré à la conception, au déploiement et à la sécurisation d'une infrastructure Active Directory représentative du système d'information d'une PME.

Le projet met en pratique l'administration centralisée des identités, la gestion des accès, le renforcement des politiques de sécurité, l'audit des événements Windows et l'automatisation PowerShell.

Il s'agit d'un environnement de laboratoire et non d'une infrastructure actuellement déployée dans une entreprise réelle.

## 2. Environnement technique

- Hyperviseur : VMware Workstation
- Système : Windows Server 2022
- Services : Active Directory Domain Services et DNS
- Contrôleur de domaine : Controleur-de-domaine-laboratoire
- Domaine : ad.lab
- Nom NetBIOS : AD
- Réseau : environnement privé de laboratoire
- Automatisation : PowerShell

## 3. Architecture Active Directory

Le domaine ad.lab contient les unités organisationnelles suivantes :

- PME
- Utilisateurs : Direction, Informatique, RH, Finance et Commercial
- Groupes
- Ordinateurs
- Serveurs

Cinq comptes de démonstration représentent les différents services : Alice Martin, Karim Bernard, Sophie Dubois, Lucas Petit et Emma Robert.

Les groupes globaux comprennent GG_Tous_Employes, GG_Direction, GG_Informatique, GG_RH, GG_Finance et GG_Commercial.

## 4. Sécurisation du domaine

La stratégie GPO-SECURITY-DOMAIN est liée au domaine.

Politique des mots de passe :
- Longueur minimale : 12 caractères
- Historique : 10 mots de passe
- Durée maximale : 90 jours
- Durée minimale : 1 jour
- Complexité activée
- Chiffrement réversible désactivé

Verrouillage des comptes :
- Seuil : 5 tentatives incorrectes
- Durée : 15 minutes
- Réinitialisation du compteur : 15 minutes

Une limite d'inactivité de 600 secondes a été configurée. Son fonctionnement reste à valider sur un poste client joint au domaine.

## 5. Audit de sécurité

La stratégie d'audit avancée couvre les ouvertures de session, les verrouillages, la gestion des comptes, les groupes de sécurité et les modifications du service d'annuaire.

Événements surveillés notamment :
- 4625 : échec d'ouverture de session
- 4740 : verrouillage d'un compte
- 4720 : création d'un compte
- 4726 : suppression d'un compte
- 4728 : ajout à un groupe global
- 4729 : retrait d'un groupe global

## 6. Scripts PowerShell

Script V2 : Scripts\Surveillance_ActiveDirectory.ps1
- Extraction et classification des événements Windows
- Identification de l'auteur, du compte et du groupe
- Export des résultats en CSV

Script V3 : Scripts\Surveillance_ActiveDirectory_V3.ps1
- Analyse des événements de sécurité
- Surveillance des opérations sur les comptes et les groupes
- Détection d'au moins cinq échecs de connexion pour un même compte sur quinze minutes
- Classification des événements par priorité
- Génération d'un rapport CSV et d'un résumé

Le script V3 fonctionne à la demande et ne constitue pas une surveillance en temps réel.

## 7. Tests réalisés

- Création, ajout à un groupe, retrait et suppression d'un compte temporaire
- Vérification des événements Windows correspondants
- Génération et contrôle des rapports CSV
- Simulation de cinq échecs de connexion sur un compte temporaire
- Validation de la détection du seuil par le script V3
- Suppression des éléments temporaires utilisés pour les tests

## 8. Organisation

- Scripts : scripts PowerShell V2 et V3
- Documentation : documentation technique détaillée
- Preuves : exports CSV et relevés de configuration
- Rapports : rapports générés par les scripts
- Sauvegardes : versions précédentes et sauvegarde complète

## 9. Limites actuelles

- Cinq comptes de démonstration sont configurés, et non 25 à 50 comptes réels.
- L'analyse est déclenchée à la demande.
- Le script ne réalise pas de corrélation avancée des adresses IP.
- Le verrouillage après inactivité reste à tester sur un poste client joint au domaine.
- Une alerte constitue un indicateur à examiner et non une preuve de compromission.

## 10. Améliorations envisagées

- Ajouter un poste Windows client joint au domaine
- Valider les stratégies de groupe sur ce poste
- Améliorer la corrélation des événements
- Planifier l'exécution des scripts
- Développer un tableau de bord de sécurité

## 11. Compétences mises en pratique

- Administration Windows Server 2022
- Active Directory et DNS
- Gestion des utilisateurs, groupes et OU
- Stratégies de groupe et durcissement
- Audit des événements Windows
- Automatisation PowerShell
- Analyse des journaux de sécurité
- Documentation technique

Projet personnel de laboratoire - AD-SECURE PME
