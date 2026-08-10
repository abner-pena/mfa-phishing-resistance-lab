<#
.SYNOPSIS
    Deploys phishing-resistant MFA controls in Entra ID: strong-method provisioning,
    a custom authentication strength, Conditional Access enforcement, and retirement
    of phishable fallback methods.

.DESCRIPTION
    Idempotent, mode-driven deployment. Each mode maps to a part of the lab README.
    Conditional Access policies are created in report-only state by default so you can
    observe impact before enforcing. Nothing is enforced until you explicitly flip state.

.PARAMETER Mode
    Provision   : Enable FIDO2 + WHfB, apply AAGUID allowlist, number matching, campaign.
    Strength    : Create the custom phishing-resistant authentication strength.
    CAAdmins    : Create the admin-scoped CA policy (report-only).
    CAAllUsers  : Create the all-users CA policy (report-only).
    RetireWeak  : Disable SMS and voice (guarded by a coverage check).

.PARAMETER BreakGlassGroupId
    Object ID of the exclusion group holding the break-glass account.

.EXAMPLE
    .\Deploy-PhishingResistantMFA.ps1 -Mode Provision

.NOTES
    Author: Abner Peña, IAM & Cloud Security Engineer
    Requires: Microsoft.Graph, Policy.ReadWrite.ConditionalAccess,
              Policy.ReadWrite.AuthenticationMethod
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Provision', 'Strength', 'CAAdmins', 'CAAllUsers', 'RetireWeak')]
    [string]$Mode,

    [string]$BreakGlassGroupId = $env:PRMFA_BREAKGLASS_GROUP,

    [string]$PolicyPath = (Join-Path $PSScriptRoot '..\policies')
)

$ErrorActionPreference = 'Stop'

function Get-JsonBody {
    param([string]$FileName)
    $path = Join-Path $PolicyPath $FileName
    if (-not (Test-Path $path)) { throw "Policy file not found: $path" }
    return Get-Content $path -Raw
}

function Connect-IfNeeded {
    if (-not (Get-MgContext)) {
        Connect-MgGraph -Scopes @(
            'Policy.ReadWrite.ConditionalAccess',
            'Policy.ReadWrite.AuthenticationMethod',
            'Policy.Read.All',
            'UserAuthenticationMethod.Read.All',
            'Directory.Read.All'
        ) | Out-Null
    }
    Write-Host "Connected to tenant: $((Get-MgContext).TenantId)" -ForegroundColor Cyan
}

function Assert-BreakGlass {
    if ([string]::IsNullOrWhiteSpace($BreakGlassGroupId)) {
        throw "BreakGlassGroupId is required for Conditional Access modes. Set -BreakGlassGroupId or `$env:PRMFA_BREAKGLASS_GROUP. Never deploy a CA policy without an emergency-access exclusion."
    }
}

Connect-IfNeeded
$graphBeta = 'https://graph.microsoft.com/beta'

switch ($Mode) {

    'Provision' {
        Write-Host "`n== Enabling FIDO2 with attestation + AAGUID allowlist ==" -ForegroundColor Green
        $fido2 = Get-JsonBody 'fido2-method-config.json'
        Invoke-MgGraphRequest -Method PATCH `
            -Uri "$graphBeta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/fido2" `
            -Body $fido2 -ContentType 'application/json'
        Write-Host "FIDO2 enabled (attestation enforced, key restrictions applied)."

        Write-Host "`n== Enabling number matching + context on Authenticator ==" -ForegroundColor Green
        $auth = Get-JsonBody 'authenticator-number-matching.json'
        Invoke-MgGraphRequest -Method PATCH `
            -Uri "$graphBeta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/microsoftAuthenticator" `
            -Body $auth -ContentType 'application/json'
        Write-Host "Number matching + app/location context enforced."

        Write-Host "`n== Applying registration campaign (P2) ==" -ForegroundColor Green
        try {
            $campaign = Get-JsonBody 'registration-campaign.json'
            Invoke-MgGraphRequest -Method PATCH `
                -Uri "$graphBeta/policies/authenticationMethodsPolicy" `
                -Body $campaign -ContentType 'application/json'
            Write-Host "Registration campaign active."
        } catch {
            Write-Warning "Registration campaign requires Entra ID P2. Skipped: $($_.Exception.Message)"
        }
    }

    'Strength' {
        Write-Host "`n== Creating custom phishing-resistant authentication strength ==" -ForegroundColor Green
        $body = Get-JsonBody 'auth-strength-phishing-resistant.json'
        $existing = Invoke-MgGraphRequest -Method GET `
            -Uri "$graphBeta/policies/authenticationStrengthPolicies?`$filter=displayName eq 'Phishing-Resistant (Custom)'"
        if ($existing.value.Count -gt 0) {
            Write-Host "Strength already exists (id $($existing.value[0].id)). Skipping create."
        } else {
            $new = Invoke-MgGraphRequest -Method POST `
                -Uri "$graphBeta/policies/authenticationStrengthPolicies" `
                -Body $body -ContentType 'application/json'
            Write-Host "Created authentication strength: $($new.id)"
        }
    }

    'CAAdmins' {
        Assert-BreakGlass
        Write-Host "`n== Creating admin-scoped CA policy (REPORT-ONLY) ==" -ForegroundColor Green
        $body = (Get-JsonBody 'ca-require-prmfa-admins.json').Replace('__BREAKGLASS_GROUP_ID__', $BreakGlassGroupId)
        Invoke-MgGraphRequest -Method POST `
            -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' `
            -Body $body -ContentType 'application/json'
        Write-Host "Admin policy created in report-only. Observe SigninLogs, then PATCH state to 'enabled'." -ForegroundColor Yellow
    }

    'CAAllUsers' {
        Assert-BreakGlass
        Write-Host "`n== Creating all-users CA policy (REPORT-ONLY) ==" -ForegroundColor Green
        $body = (Get-JsonBody 'ca-require-prmfa-allusers.json').Replace('__BREAKGLASS_GROUP_ID__', $BreakGlassGroupId)
        Invoke-MgGraphRequest -Method POST `
            -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' `
            -Body $body -ContentType 'application/json'
        Write-Host "All-users policy created in report-only. Do NOT enforce until admin policy is stable and coverage is high." -ForegroundColor Yellow
    }

    'RetireWeak' {
        Write-Host "`n== Coverage gate before disabling SMS/voice ==" -ForegroundColor Green
        $report = & (Join-Path $PSScriptRoot 'Get-MFACoverageReport.ps1') -ReturnObject
        $covered = ($report | Where-Object PhishingResistant).Count
        $total   = $report.Count
        $pct     = if ($total -gt 0) { [math]::Round(100 * $covered / $total, 1) } else { 0 }
        Write-Host "Phishing-resistant coverage: $covered / $total ($pct%)"
        if ($pct -lt 95) {
            throw "Coverage $pct% is below the 95% gate. Provision more strong methods before retiring SMS/voice, or you will strand users."
        }
        Write-Host "Coverage gate passed. Disabling SMS and voice." -ForegroundColor Green
        foreach ($m in @('sms', 'voice')) {
            Invoke-MgGraphRequest -Method PATCH `
                -Uri "$graphBeta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$m" `
                -Body '{"state":"disabled"}' -ContentType 'application/json'
            Write-Host "Disabled method: $m"
        }
    }
}

Write-Host "`nDone: mode '$Mode'." -ForegroundColor Cyan
