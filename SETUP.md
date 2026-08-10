# Setup

Environment and prerequisites for the Phishing-Resistant MFA Lab.

## Licensing

- **Entra ID P1** is the minimum: Conditional Access, authentication strengths, and the Authentication Methods policy all require it.
- **Entra ID P2** adds the authentication method **registration campaign** and the Identity Protection risk signals referenced in the KQL. The core lab works on P1; the registration nudge and risk-based scoping need P2.

## Roles

You need one of:

- **Global Administrator**, or
- **Conditional Access Administrator** plus **Authentication Policy Administrator** (least-privilege split; preferred).

## Break-glass account

Before touching any Conditional Access policy, confirm you have at least one **emergency access (break-glass) account**:

- Cloud-only, `.onmicrosoft.com`, not tied to any single person.
- Excluded from every Conditional Access policy in this lab (the policy JSON already references an exclusion group; put the account in it).
- Credentials stored offline and monitored for sign-in.

Locking yourself out of a phishing-resistant policy with no break-glass is the classic self-inflicted outage. Do not skip this.

## Test authenticators

Have at least one of the following to test enforcement end to end:

- A **FIDO2 security key** whose model is on the AAGUID allowlist in `policies/fido2-method-config.json` (the sample uses YubiKey 5 series AAGUIDs; replace with your own key's AAGUID via `Get-FIDO2AAGUID` guidance in the deploy script comments).
- A **Windows Hello for Business** capable device (TPM 2.0, Windows 10/11 Enterprise or Pro, joined or hybrid-joined to Entra).

## Tooling

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
Connect-MgGraph -Scopes @(
  "Policy.ReadWrite.ConditionalAccess",
  "Policy.ReadWrite.AuthenticationMethod",
  "Policy.Read.All",
  "UserAuthenticationMethod.Read.All",
  "Directory.Read.All"
)
```

Select the beta profile where noted in the scripts, since some authentication-method and authentication-strength operations are still under the beta endpoint:

```powershell
# scripts switch profile internally where required
```

## Log Analytics / Sentinel

The KQL in `kql/` runs against `SigninLogs`. Confirm the **SignInLogs** diagnostic setting on Entra ID is forwarding to your Log Analytics workspace (or Sentinel-connected workspace) before expecting results. Allow up to 60 minutes for initial ingestion.

## Recommended rollout order

1. `Provision` then run the registration campaign. Wait for coverage.
2. `Strength` to create the custom authentication strength.
3. `CAAdmins` in report-only, observe, then enforce.
4. `CAAllUsers` in report-only, observe, then enforce.
5. `RetireWeak` only after `Get-MFACoverageReport.ps1` shows 95 percent or higher coverage.
