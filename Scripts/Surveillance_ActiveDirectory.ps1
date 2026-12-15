
# ============================================================
# AD-SECURE PME
# Surveillance Active Directory - Version 2
# ============================================================

param(
    [ValidateRange(1,365)]
    [int]$Jours = 1
)

$DossierRapports = "C:\AD-AUDIT"

# Verifier les droits administrateur
$Identite = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identite)

if (-not $Principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    Write-Host "ERREUR : lancer PowerShell en administrateur." -ForegroundColor Red
    exit 1
}

# Preparer la periode de recherche
$DateDebut = (Get-Date).AddDays(-$Jours)

# Evenements a surveiller
$Identifiants = @(
    4625, # Connexion echouee
    4740, # Compte verrouille
    4720, # Creation de compte
    4722, # Activation de compte
    4725, # Desactivation de compte
    4726, # Suppression de compte
    4728, # Ajout a un groupe global
    4729, # Retrait d'un groupe global
    4732, # Ajout a un groupe local
    4733, # Retrait d'un groupe local
    4738  # Modification d'un compte
)

Write-Host "Analyse des evenements de securite..." -ForegroundColor Cyan

$Evenements = @(
    Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        StartTime = $DateDebut
        Id = $Identifiants
    } -ErrorAction SilentlyContinue
)

if ($Evenements.Count -eq 0) {
    Write-Host "Aucun evenement trouve pour cette periode." -ForegroundColor Yellow
    exit 0
}

# Traduire les identifiants en descriptions
$Descriptions = @{
    4625 = "Echec de connexion"
    4740 = "Verrouillage de compte"
    4720 = "Creation de compte"
    4722 = "Activation de compte"
    4725 = "Desactivation de compte"
    4726 = "Suppression de compte"
    4728 = "Ajout a un groupe global"
    4729 = "Retrait d'un groupe global"
    4732 = "Ajout a un groupe local"
    4733 = "Retrait d'un groupe local"
    4738 = "Modification de compte"
}

# Construire le rapport detaille
$Rapport = foreach ($Evenement in $Evenements) {

    # Lire les donnees structurees de l'evenement Windows
    [xml]$Xml = $Evenement.ToXml()
    $Donnees = @{}

    foreach ($Element in $Xml.Event.EventData.Data) {
        if ($Element.Name) {
            $Donnees[[string]$Element.Name] = [string]$Element.InnerText
        }
    }

    # Identifier l'auteur de l'operation
    $Auteur = $Donnees["SubjectUserName"]
    if ([string]::IsNullOrWhiteSpace($Auteur)) {
        $Auteur = "Non disponible"
    }

    # Identifier le compte et le groupe concernes
if ($Evenement.Id -in @(4728,4729,4732,4733)) {
    $Compte = $Donnees["MemberName"]
    $Groupe = $Donnees["TargetUserName"]
    if ($Compte -match '^CN=([^,]+)') {
        $Compte = $Matches[1]
    }
} else {
    $Compte = $Donnees["TargetUserName"]
    $Groupe = "Non applicable"
}
if ([string]::IsNullOrWhiteSpace($Compte)) {
    $Compte = "Non disponible"
}
if ([string]::IsNullOrWhiteSpace($Groupe)) {
    $Groupe = "Non applicable"
}

    # Definir la description
    $Description = $Descriptions[[int]$Evenement.Id]

    # Definir le niveau de priorite
    $Priorite = "Moyenne"

    if ($Evenement.Id -in @(4625,4740,4726,4728,4729,4732,4733)) {
        $Priorite = "Elevee"
    }

    [PSCustomObject]@{
        Date        = $Evenement.TimeCreated
        Identifiant = $Evenement.Id
        Operation   = $Description
        Auteur      = $Auteur
        Compte      = $Compte
        Groupe      = $Groupe
        Priorite    = $Priorite
        Message     = ($Evenement.Message -replace "`r?`n", " ")
    }
}

# Generer le fichier CSV date
$Horodatage = Get-Date -Format "yyyyMMdd_HHmmss"
$Fichier = Join-Path $DossierRapports "Rapport_Securite_AD_V2_$Horodatage.csv"

$Rapport |
    Sort-Object Date -Descending |
    Export-Csv -Path $Fichier -NoTypeInformation -Encoding UTF8 -Delimiter ';'

Write-Host ""
Write-Host "Rapport V2 genere avec succes !" -ForegroundColor Green
Write-Host "Nombre d'evenements : $($Rapport.Count)"
Write-Host "Fichier : $Fichier"
