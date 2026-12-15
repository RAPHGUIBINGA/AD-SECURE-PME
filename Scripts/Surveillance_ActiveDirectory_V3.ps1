# ============================================================
# AD-SECURE PME
# Surveillance Active Directory - Version 3
# Detection des activites suspectes
# ============================================================

param(
    [ValidateRange(1,365)]
    [int]$Jours = 1
)

$DossierRapports = "C:\AD-AUDIT"

# Verification des droits administrateur
$Identite = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identite)

if (-not $Principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    Write-Host "ERREUR : lancer PowerShell en administrateur." -ForegroundColor Red
    return
}

$DateDebut = (Get-Date).AddDays(-$Jours)

# Evenements surveilles
$Identifiants = @(
    4625, 4740, 4720, 4722, 4725, 4726,
    4728, 4729, 4732, 4733, 4738
)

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

Write-Host "Analyse des evenements de securite..." -ForegroundColor Cyan

$EvenementsBruts = @(
    Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        StartTime = $DateDebut
        Id = $Identifiants
    } -ErrorAction SilentlyContinue
)

if ($EvenementsBruts.Count -eq 0) {
    Write-Host "Aucun evenement trouve pour cette periode." -ForegroundColor Yellow
    return
}

# Extraction des informations structurees
$DonneesEvenements = foreach ($Evenement in $EvenementsBruts) {

    [xml]$Xml = $Evenement.ToXml()
    $Donnees = @{}

    foreach ($Element in $Xml.Event.EventData.Data) {
        if ($Element.Name) {
            $Donnees[[string]$Element.Name] = [string]$Element.InnerText
        }
    }

    $Auteur = $Donnees["SubjectUserName"]
    if ([string]::IsNullOrWhiteSpace($Auteur)) {
        $Auteur = "Non disponible"
    }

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

    if ([string]::IsNullOrWhiteSpace($Compte) -or $Compte -eq "-") {
        $Compte = "Non disponible"
    }

    if ([string]::IsNullOrWhiteSpace($Groupe)) {
        $Groupe = "Non applicable"
    }

    [PSCustomObject]@{
        Date        = $Evenement.TimeCreated
        Identifiant = $Evenement.Id
        Operation   = $Descriptions[[int]$Evenement.Id]
        Auteur      = $Auteur
        Compte      = $Compte
        Groupe      = $Groupe
        Message     = ($Evenement.Message -replace "`r?`n", " ")
    }
}

# Classification et detection des activites suspectes
$Rapport = foreach ($Evenement in $DonneesEvenements) {

    $Priorite = "Faible"
    $Alerte = "Aucune"
    $Recommandation = "Aucune action immediate."

    switch ($Evenement.Identifiant) {

        4625 {
            $DateLimite = $Evenement.Date.AddMinutes(-15)

            $NbEchecs = @(
                $DonneesEvenements | Where-Object {
                    $_.Identifiant -eq 4625 -and
                    $_.Compte -eq $Evenement.Compte -and
                    $_.Date -le $Evenement.Date -and
                    $_.Date -ge $DateLimite
                }
            ).Count

            if ($NbEchecs -ge 5) {
                $Priorite = "Elevee"
                $Alerte = "ALERTE"
                $Recommandation = "Au moins 5 echecs en 15 minutes. Verifier l'origine des connexions."
            } else {
                $Priorite = "Faible"
                $Alerte = "Surveillance"
                $Recommandation = "Echec de connexion. Surveiller les tentatives suivantes."
            }
        }

        4740 {
            $Priorite = "Elevee"
            $Alerte = "ALERTE"
            $Recommandation = "Compte verrouille. Identifier la source des tentatives."
        }

        4720 {
            $Priorite = "Moyenne"
            $Alerte = "A verifier"
            $Recommandation = "Verifier que la creation du compte a ete autorisee."
        }

        4722 {
            $Priorite = "Moyenne"
            $Alerte = "A verifier"
            $Recommandation = "Verifier que la reactivation du compte est autorisee."
        }

        4725 {
            $Priorite = "Moyenne"
            $Alerte = "A verifier"
            $Recommandation = "Verifier que la desactivation du compte est autorisee."
        }

        4726 {
            $Priorite = "Elevee"
            $Alerte = "ALERTE"
            $Recommandation = "Verifier que la suppression du compte est autorisee."
        }

        { $_ -in 4728,4732 } {
            $Priorite = "Elevee"
            $Alerte = "A verifier"
            $Recommandation = "Verifier que l'ajout au groupe est autorise."
        }

        { $_ -in 4729,4733 } {
            $Priorite = "Moyenne"
            $Alerte = "A verifier"
            $Recommandation = "Verifier que le retrait du groupe est autorise."
        }

        4738 {
            $Priorite = "Moyenne"
            $Alerte = "A verifier"
            $Recommandation = "Verifier les modifications du compte."
        }
    }

    [PSCustomObject]@{
        Date            = $Evenement.Date
        Identifiant     = $Evenement.Identifiant
        Operation       = $Evenement.Operation
        Auteur          = $Evenement.Auteur
        Compte          = $Evenement.Compte
        Groupe          = $Evenement.Groupe
        Priorite        = $Priorite
        Alerte          = $Alerte
        Recommandation  = $Recommandation
        Message         = $Evenement.Message
    }
}

# Export du rapport CSV
$Horodatage = Get-Date -Format "yyyyMMdd_HHmmss"
$Fichier = Join-Path $DossierRapports "Rapport_Securite_AD_V3_$Horodatage.csv"

$Rapport |
    Sort-Object Date -Descending |
    Export-Csv -Path $Fichier -NoTypeInformation -Encoding UTF8 -Delimiter ';'

# Resume des alertes
$NbAlertes = @($Rapport | Where-Object { $_.Alerte -eq "ALERTE" }).Count
$NbAVerifier = @($Rapport | Where-Object { $_.Alerte -eq "A verifier" }).Count
$NbSurveillance = @($Rapport | Where-Object { $_.Alerte -eq "Surveillance" }).Count

Write-Host ""
Write-Host "Rapport V3 genere avec succes !" -ForegroundColor Green
Write-Host "Evenements analyses : $($Rapport.Count)"
Write-Host "Alertes elevees : $NbAlertes" -ForegroundColor Red
Write-Host "Evenements a verifier : $NbAVerifier" -ForegroundColor Yellow
Write-Host "Evenements sous surveillance : $NbSurveillance" -ForegroundColor Cyan
Write-Host "Fichier : $Fichier"
