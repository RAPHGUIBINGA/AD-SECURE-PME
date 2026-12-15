# AD-SECURE PME

**Laboratoire de sécurisation Active Directory avec Windows Server 2022 et PowerShell**

[![Windows Server 2022](https://img.shields.io/badge/Windows%20Server-2022-0078D4?logo=windows)](https://www.microsoft.com/windows-server)
[![PowerShell](https://img.shields.io/badge/PowerShell-Automatisation-5391FE?logo=powershell)](https://learn.microsoft.com/powershell/)
[![Active Directory](https://img.shields.io/badge/Active%20Directory-AD%20DS-0A66C2)](https://learn.microsoft.com/windows-server/identity/ad-ds/)
[![Lab](https://img.shields.io/badge/Environnement-Laboratoire-orange)]()

## Présentation

AD-SECURE PME est un laboratoire personnel consacré à la conception, au déploiement et au renforcement d'une infrastructure Active Directory représentative de l'organisation d'une petite ou moyenne entreprise.

Le projet met en pratique l'administration centralisée des identités, l'organisation des comptes et des groupes, la configuration de stratégies de sécurité, l'audit des événements Windows et l'automatisation de contrôles avec PowerShell.

> **Périmètre :** il s'agit d'un environnement pédagogique isolé. Il ne représente pas une infrastructure actuellement déployée dans une entreprise réelle.

## Objectifs

- Déployer un domaine Active Directory et le service DNS.
- Organiser les utilisateurs et les groupes au moyen d'unités organisationnelles.
- Appliquer des paramètres de sécurité au niveau du domaine.
- Activer et examiner des événements d'audit Windows.
- Automatiser l'extraction et la classification d'événements avec PowerShell.
- Produire des rapports CSV exploitables pour un contrôle de sécurité.

## Environnement technique

| Élément | Configuration |
|---|---|
| Hyperviseur | VMware Workstation |
| Système | Windows Server 2022 |
| Services | Active Directory Domain Services (AD DS), DNS |
| Contrôleur de domaine (nom anonymisé) | `Controleur-de-domaine-laboratoire` |
| Domaine de laboratoire | `ad.lab` |
| Nom NetBIOS | `AD` |
| Réseau | Environnement privé de laboratoire |
| Automatisation | Windows PowerShell |

## Architecture Active Directory

Le domaine `ad.lab` comprend une unité organisationnelle principale `PME`, organisée autour des conteneurs suivants :

```text
PME
├── Utilisateurs
│   ├── Direction
│   ├── Informatique
│   ├── RH
│   ├── Finance
│   └── Commercial
├── Groupes
├── Ordinateurs
└── Serveurs
```

Cinq comptes fictifs de démonstration représentent les différents services. Les groupes globaux configurés sont :

- `GG_Tous_Employes`
- `GG_Direction`
- `GG_Informatique`
- `GG_RH`
- `GG_Finance`
- `GG_Commercial`

## Mesures de sécurisation configurées

La stratégie `GPO-SECURITY-DOMAIN` est liée au domaine.

### Politique des mots de passe

| Paramètre | Valeur configurée |
|---|---:|
| Longueur minimale | 12 caractères |
| Historique | 10 mots de passe |
| Durée maximale | 90 jours |
| Durée minimale | 1 jour |
| Complexité | Activée |
| Chiffrement réversible | Désactivé |

### Verrouillage des comptes

| Paramètre | Valeur configurée |
|---|---:|
| Seuil de tentatives incorrectes | 5 |
| Durée du verrouillage | 15 minutes |
| Réinitialisation du compteur | 15 minutes |

Une limite d'inactivité de 600 secondes a également été configurée. Son fonctionnement reste à valider sur un poste client joint au domaine.

## Audit de sécurité Windows

La stratégie d'audit avancée couvre notamment les ouvertures de session, les verrouillages, la gestion des comptes, les groupes de sécurité et les modifications du service d'annuaire.

| Événement | Signification |
|---|---|
| `4625` | Échec d'ouverture de session |
| `4740` | Verrouillage d'un compte |
| `4720` | Création d'un compte |
| `4726` | Suppression d'un compte |
| `4728` | Ajout à un groupe global |
| `4729` | Retrait d'un groupe global |

## Automatisation PowerShell

Deux versions du script de surveillance sont présentes dans le dépôt.

| Script | Fonctionnalités |
|---|---|
| `Scripts/Surveillance_ActiveDirectory.ps1` (V2) | Extraction et classification des événements Windows, identification de l'auteur, du compte et du groupe, export CSV. |
| `Scripts/Surveillance_ActiveDirectory_V3.ps1` (V3) | Analyse des événements de sécurité, détection d'au moins cinq échecs de connexion pour un même compte sur une fenêtre de quinze minutes, classification par priorité, rapport CSV et résumé. |

Le script V3 est exécuté à la demande : il ne constitue pas un dispositif de surveillance en temps réel.

## Tests réalisés et éléments de preuve

Les tests documentés dans le laboratoire comprennent :

- La création, l'ajout à un groupe, le retrait d'un groupe et la suppression d'un compte temporaire.
- La vérification des événements Windows associés.
- La génération et le contrôle de rapports CSV.
- La simulation de cinq échecs de connexion sur un compte temporaire.
- La vérification de la détection du seuil par le script V3.
- La suppression des éléments temporaires utilisés pour les tests.

Les fichiers du dossier `Preuves/` contiennent des exports et relevés issus de ces vérifications.

## Organisation du dépôt

```text
AD-SECURE-PME/
├── Documentation/   # Documentation technique
├── Preuves/         # Exports CSV et relevés de configuration
├── Scripts/         # Scripts PowerShell V2 et V3
├── .gitignore
└── README.md
```

Les rapports générés localement et les fichiers temporaires sont exclus du suivi Git par `.gitignore`.

## Limites connues

- Le laboratoire comporte cinq comptes de démonstration, et non 25 à 50 comptes réels.
- L'analyse des événements est déclenchée à la demande.
- Le script ne réalise pas de corrélation avancée des adresses IP.
- Le verrouillage après inactivité reste à tester sur un poste client joint au domaine.
- Une alerte constitue un indicateur à examiner et non une preuve de compromission.

## Pistes d'amélioration

- Ajouter un poste Windows client joint au domaine.
- Valider les stratégies de groupe sur ce poste.
- Améliorer la corrélation des événements.
- Planifier l'exécution des scripts.
- Développer un tableau de bord de sécurité.

## Compétences mises en pratique

- Administration de Windows Server 2022.
- Active Directory Domain Services et DNS.
- Gestion des utilisateurs, groupes et unités organisationnelles.
- Stratégies de groupe et renforcement de la sécurité.
- Audit des événements Windows.
- Automatisation et traitement de journaux avec PowerShell.
- Génération et exploitation de rapports CSV.
- Documentation technique.

---

**Projet personnel de laboratoire — AD-SECURE PME**
