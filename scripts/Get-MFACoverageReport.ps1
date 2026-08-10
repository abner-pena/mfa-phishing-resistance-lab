<#
.SYNOPSIS
    Reports per-user authentication method registration and flags who has a
    phishing-resistant method (FIDO2, Windows Hello for Business, or certificate-based auth).

.DESCRIPTION
    Reads the authentication methods registered on every member user and classifies each
    as phishing-resistant or not. Use this before enforcing a phishing-resistant
    Conditional Access policy or retiring SMS/voice, so you know exactly who is ready.

.PARAMETER OutFile
    Optional CSV path for the full report.

.PARAMETER ReturnObject
    Return the report objects to the pipeline (used by Deploy-PhishingResistantMFA -Mode RetireWeak).

.EXAMPLE
    .\Get-MFACoverageReport.ps1 -OutFile .\coverage.csv

.NOTES
    Author: Abner Peña, IAM & Cloud Security Engineer
    Requires: UserAuthenticationMethod.Read.All, User.Read.All
#>

[CmdletBinding()]
param(
    [string]$OutFile,
    [switch]$ReturnObject
)

$ErrorActionPreference = 'Stop'

if (-not (Get-MgContext)) {
    Connect-MgGraph -Scopes 'UserAuthenticationMethod.Read.All', 'User.Read.All' | Out-Null
}

# OData types that count as phishing-resistant.
$phishResistantTypes = @(
    '#microsoft.graph.fido2AuthenticationMethod',
    '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod',
    '#microsoft.graph.x509CertificateAuthenticationMethod'
)

# Phishable / fatigue-able methods worth reporting on during migration.
$weakTypes = @(
    '#microsoft.graph.phoneAuthenticationMethod',              # SMS / voice
    '#microsoft.graph.softwareOathAuthenticationMethod'        # TOTP
)

Write-Host "Enumerating member users..." -ForegroundColor Cyan
$users = Get-MgUser -All -Filter "userType eq 'Member' and accountEnabled eq true" `
    -Property Id, UserPrincipalName, DisplayName

$report = foreach ($u in $users) {
    $methods = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/users/$($u.Id)/authentication/methods"
    $types = $methods.value.'@odata.type'

    [pscustomobject]@{
        DisplayName        = $u.DisplayName
        UserPrincipalName  = $u.UserPrincipalName
        HasFIDO2           = $types -contains '#microsoft.graph.fido2AuthenticationMethod'
        HasWHfB            = $types -contains '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod'
        HasCBA             = $types -contains '#microsoft.graph.x509CertificateAuthenticationMethod'
        HasPhone           = $types -contains '#microsoft.graph.phoneAuthenticationMethod'
        HasTOTP            = $types -contains '#microsoft.graph.softwareOathAuthenticationMethod'
        PhishingResistant  = [bool]($types | Where-Object { $_ -in $phishResistantTypes })
        WeakMethodPresent  = [bool]($types | Where-Object { $_ -in $weakTypes })
    }
}

$covered = ($report | Where-Object PhishingResistant).Count
$total   = $report.Count
$pct     = if ($total -gt 0) { [math]::Round(100 * $covered / $total, 1) } else { 0 }

Write-Host ""
Write-Host "Phishing-resistant coverage: $covered / $total ($pct%)" -ForegroundColor Green
Write-Host "Users still relying only on weak methods: $((($report | Where-Object { -not $_.PhishingResistant -and $_.WeakMethodPresent }).Count))" -ForegroundColor Yellow

if ($OutFile) {
    $report | Sort-Object PhishingResistant, DisplayName | Export-Csv -Path $OutFile -NoTypeInformation
    Write-Host "Report written to $OutFile"
}

if ($ReturnObject) { return $report }
