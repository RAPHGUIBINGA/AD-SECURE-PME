# AD-SECURE PME
## Surveillance Active Directory — Version 3

### 1. Présentation

La version 3 de l'outil AD-SECURE PME analyse les événements du journal Windows Security afin d'identifier les opérations sensibles et certaines activités suspectes dans un environnement Active Directory.

- Système : Windows Server 2022
- Domaine : ad.lab
- Contrôleur de domaine : Controleur-de-domaine-laboratoire
- Langage : PowerShell
- Journal analysé : Security
- Script : `C:\AD-AUDIT\Scripts\Surveillance_ActiveDirectory_V3.ps1`

### 2. Fonctionnalités

- Vérification des droits administrateur.
- Analyse sur une période configurable de 1 à 365 jours.
- Extraction des données structurées des événements XML.
- Identification de l'auteur, du compte et du groupe concernés.
- Classification des événements par priorité.
- Détection de cinq échecs de connexion ou plus pour un même compte sur une fenêtre glissante de 15 minutes.
- Export des résultats en CSV.
- Affichage d'un résumé des alertes.

### 3. Événements surveillés

| ID | Opération |
|---|---|
| 4625 | Échec de connexion |
| 4740 | Verrouillage de compte |
| 4720 | Création de compte |
| 4722 | Activation de compte |
| 4725 | Désactivation de compte |
| 4726 | Suppression de compte |
| 4728 | Ajout à un groupe global |
| 4729 | Retrait d'un groupe global |
| 4732 | Ajout à un groupe local |
| 4733 | Retrait d'un groupe local |
| 4738 | Modification de compte |

### 4. Règles de classification

**Priorité élevée :**
- Cinq échecs de connexion ou plus en quinze minutes pour le même compte.
- Verrouillage d'un compte.
- Suppression d'un compte.
- Ajout à un groupe global ou local (vérification requise).

**Priorité moyenne :**
- Création, activation, désactivation ou modification d'un compte.
- Retrait d'un groupe.

**Priorité faible :**
- Échec de connexion isolé, placé sous surveillance.

Une alerte signale un événement à examiner. Elle ne prouve pas à elle seule une compromission.

### 5. Format des rapports

Les rapports CSV comportent les champs suivants :

- Date
- Identifiant
- Opération
- Auteur
- Compte
- Groupe
- Priorité
- Alerte
- Recommandation
- Message

Les fichiers sont générés dans `C:\AD-AUDIT` avec un horodatage.

### 6. Test fonctionnel réalisé

Un compte temporaire `utilisateur_test_02` a servi à simuler cinq échecs de connexion.

Résultats constatés :
- Cinq événements Windows 4625 enregistrés pour ce compte.
- Les quatre premiers événements classés en surveillance.
- Le cinquième déclenche une alerte élevée.
- Le rapport CSV contient les événements et les recommandations.

Le compte temporaire et sa stratégie de mot de passe spécifique ont ensuite été supprimés.

La politique générale du domaine a été vérifiée :
- Longueur minimale : 12 caractères.
- Historique : 10 mots de passe.
- Seuil de verrouillage : 5 tentatives.
- Durée du verrouillage : 15 minutes.

### 7. Limites techniques

- L'analyse est effectuée à la demande et non en temps réel.
- Les événements disponibles dépendent du journal Security et de la période sélectionnée.
- La détection des échecs est basée sur le compte, sans corrélation avec l'adresse IP source.
- Une vérification humaine reste nécessaire pour déterminer si une activité est malveillante.
- Tous les types d'événements surveillés n'ont pas encore été testés individuellement.

### 8. Évolutions envisagées

- Tableau de bord de sécurité.
- Historique des alertes.
- Corrélation par compte et adresse IP.
- Amélioration de la classification des événements.
- Automatisation périodique des analyses.

---

**Projet : AD-SECURE PME**
Surveillance et sécurisation d'un environnement Active Directory de PME.
