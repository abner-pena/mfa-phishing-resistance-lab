# Phishing-Resistant MFA Lab

A hands-on Entra ID build that moves an organization off phishable second factors (SMS, voice, and push approvals) and onto phishing-resistant authentication: FIDO2 security keys, Windows Hello for Business, and certificate-based auth, enforced through Conditional Access authentication strengths. The goal is simple to state and hard to do well: make it so that a stolen password, a relayed one-time code, or an MFA-fatigue prompt-bombing campaign cannot get an attacker into an account.

**Author:** Abner Peña, IAM & Cloud Security Engineer
**Stack:** Entra ID (P1/P2), Conditional Access, Authentication Strengths, FIDO2/WebAuthn, Windows Hello for Business, Microsoft Authenticator (number matching), Microsoft Graph PowerShell, KQL

---

## Overview

Not all MFA is equal. The factor that mattered in 2018, a six digit code or a push notification, is now routinely defeated in the wild:

- **SMS and voice OTP** are phishable in real time. An attacker-in-the-middle proxy (Evilginx, Modlishka) sits between the user and the real sign-in page, captures the password and the code as the user types them, and replays them before they expire.
- **Standard push approval** is vulnerable to MFA fatigue. The attacker has the password and hammers the user with approval prompts until someone taps Approve to make their phone stop buzzing. This is exactly how the 2022 Uber and Cisco intrusions started.
- **TOTP authenticator codes** are still phishable through the same real-time proxy, because the code is a shared secret the user reads out and types in.

Phishing-resistant methods break this because the credential is cryptographically bound to the origin (the real domain) and never leaves the device. A FIDO2 key signs a challenge that includes the relying-party ID; if the domain is a look-alike proxy, the signature does not validate and there is nothing for the attacker to replay. There is no code to read, no prompt to fat-finger, no secret to phish.

This lab builds the enforcement layer that requires those methods:

| Control | What it enforces | Attack it stops |
|---|---|---|
| Authentication strength (Conditional Access) | Only FIDO2, WHfB, or CBA satisfy MFA for scoped users and apps | AITM proxy credential replay |
| Number matching + context (Authenticator) | User types a server-shown number and sees app/location | MFA fatigue / prompt bombing |
| Registration campaign + Authentication Methods policy | Migrate users onto strong methods, retire SMS/voice | Weak-method fallback |
| FIDO2 key restrictions (AAGUID allowlist) | Only attested, approved key models can register | Rogue or low-assurance keys |
| KQL detections | Flag legacy-method sign-ins, fatigue patterns, downgrades | Blind spots during rollout |

Every policy here is exported as importable JSON so the whole configuration is version-controlled and reproducible, and the Graph PowerShell scripts deploy and audit it end to end.

---

## The layered model

Phishing resistance is not a single switch. It is three layers that have to move together:

1. **Provision the strong method.** Users need a FIDO2 key registered, Windows Hello for Business provisioned, or a certificate issued before you can require it. Enforce before provisioning and you lock everyone out.
2. **Require it with authentication strength.** A Conditional Access policy scoped to the right users and apps that accepts only phishing-resistant methods. Start with admins, expand to all users.
3. **Retire the weak fallback.** Turn off SMS and voice in the Authentication Methods policy so a downgrade path does not quietly undo the enforcement.

The order matters. This lab walks all three in the sequence that avoids a lockout.

---

## Prerequisites

See [SETUP.md](SETUP.md) for the full environment. In short: an Entra ID tenant with P1 (P2 for the registration campaign and Identity Protection signals), Microsoft Graph PowerShell, a break-glass account excluded from every policy, at least one FIDO2 security key for testing (or a Windows Hello for Business capable device), and Global Administrator (or Conditional Access + Authentication Policy Administrator) rights.

---

## Part 1: Provision phishing-resistant methods first

Before any enforcement, get strong methods onto accounts. Start with the Authentication Methods policy and enable FIDO2 and Windows Hello for Business.

Run the deploy script in `provision` mode:

```powershell
.\scripts\Deploy-PhishingResistantMFA.ps1 -Mode Provision
```

This enables FIDO2 tenant-wide, turns on attestation enforcement, and applies an AAGUID allowlist so only approved key models (for example YubiKey 5 series) can register. The allowlist lives in [`policies/fido2-method-config.json`](policies/fido2-method-config.json). Restricting by AAGUID matters because it is how you guarantee the registered authenticators actually meet your assurance bar instead of trusting whatever a user bought.

For number matching, the deploy script also pushes the Microsoft Authenticator configuration in [`policies/authenticator-number-matching.json`](policies/authenticator-number-matching.json), which forces number matching and shows application and geographic context on every prompt. Number matching alone kills the fatigue attack: the user cannot approve without reading a number off the actual sign-in screen, so a blind prompt storm has nothing to approve.

Then run a **registration campaign** (P2) so users are nudged to add a strong method at sign-in. The campaign config is in [`policies/registration-campaign.json`](policies/registration-campaign.json).

---

## Part 2: Define an authentication strength

Authentication strengths are the mechanism that lets Conditional Access say "MFA is not enough, it has to be phishing-resistant MFA." Entra ships a built-in **Phishing-resistant MFA** strength (FIDO2, WHfB, CBA). This lab also defines a custom strength so you can, for example, allow a specific FIDO2 AAGUID plus CBA and nothing else.

Create the custom strength:

```powershell
.\scripts\Deploy-PhishingResistantMFA.ps1 -Mode Strength
```

The definition is in [`policies/auth-strength-phishing-resistant.json`](policies/auth-strength-phishing-resistant.json). It maps to these allowed combinations:

- `fido2` (security key)
- `windowsHelloForBusiness`
- `x509CertificateMultiFactor` (certificate-based auth)

Notably it does **not** include `password,microsoftAuthenticatorPush` or `password,sms`, which is the whole point.

---

## Part 3: Enforce with Conditional Access, admins first

Now the enforcement policy. Scope it to privileged roles first, because admins are the highest-value target and the smallest, most controllable population.

Import the admin policy:

```powershell
.\scripts\Deploy-PhishingResistantMFA.ps1 -Mode CAAdmins
```

The policy in [`policies/ca-require-prmfa-admins.json`](policies/ca-require-prmfa-admins.json) targets a directory-role assignment set (Global Admin, Privileged Role Admin, Security Admin, Application Admin, and the rest of the Microsoft-recommended protected roles), grants access only on satisfying the phishing-resistant strength, and excludes the break-glass account.

Deploy it in **report-only** first (the script sets `state: enabledForReportingButNotEnforced`), watch the sign-in logs for a few days using the KQL in Part 5, confirm no legitimate admin is blocked, then flip to `enabled`.

Once admins are stable, expand to all users with [`policies/ca-require-prmfa-allusers.json`](policies/ca-require-prmfa-allusers.json):

```powershell
.\scripts\Deploy-PhishingResistantMFA.ps1 -Mode CAAllUsers
```

Same pattern: report-only, observe, enforce.

---

## Part 4: Retire the phishable fallback

Enforcement is only as strong as the weakest method still enabled. If SMS is still on, a user (or an attacker who has the password) can register a phone number and downgrade. Disable SMS and voice in the Authentication Methods policy:

```powershell
.\scripts\Deploy-PhishingResistantMFA.ps1 -Mode RetireWeak
```

This sets `sms` and `voice` to disabled and leaves only FIDO2, Windows Hello, certificate-based auth, and (as a transitional bridge) number-matched Authenticator. Do this only after Parts 1 through 3 are enforced and registration coverage is high, or you will strand users who have not yet provisioned a strong method. The script prints a coverage check before it makes the change and refuses to proceed if fewer than 95 percent of scoped users have a phishing-resistant method registered.

---

## Part 5: Detect gaps and downgrades

Enforcement needs monitoring, especially during rollout. The queries in [`kql/`](kql) run against the `SigninLogs` table in Log Analytics or Sentinel.

- [`detect-legacy-mfa-methods.kql`](kql/detect-legacy-mfa-methods.kql) surfaces any successful sign-in that satisfied MFA with SMS, voice, or push, so you can see who still depends on a phishable method before you retire it.
- [`detect-mfa-fatigue.kql`](kql/detect-mfa-fatigue.kql) flags accounts with a burst of denied or timed-out MFA prompts followed by an approval, the signature of a prompt-bombing attack.
- [`detect-auth-strength-failures.kql`](kql/detect-auth-strength-failures.kql) reports sign-ins blocked by the phishing-resistant Conditional Access policy, which tells you both that enforcement is working and which users still need to provision a key.

Run `Get-MFACoverageReport.ps1` to produce a per-user registration report so you know exactly who is ready before you enforce or retire anything:

```powershell
.\scripts\Get-MFACoverageReport.ps1 -OutFile .\coverage.csv
```

---

## Key takeaways

- **"MFA on" is not the finish line.** SMS, voice, TOTP, and standard push are all phishable or fatigue-able. Phishing resistance requires origin-bound credentials: FIDO2, Windows Hello for Business, or certificate-based auth.
- **Authentication strengths are the enforcement primitive.** They let Conditional Access demand a specific class of factor, not just "any second factor."
- **Sequence prevents lockouts.** Provision strong methods, then require them in report-only, then enforce, then retire the weak fallback. Reverse that order and you either lock users out or leave a downgrade path open.
- **Number matching neutralizes fatigue for the transitional period** while users migrate to keys, and AAGUID allowlisting guarantees the keys they register actually meet the assurance bar.
- **Monitor the rollout.** KQL detections for legacy-method sign-ins, fatigue bursts, and policy blocks turn a risky migration into an observable one.

---

## Technologies used

Entra ID Conditional Access, Authentication Strengths, Authentication Methods policy, FIDO2/WebAuthn security keys, Windows Hello for Business, certificate-based authentication, Microsoft Authenticator number matching, Microsoft Graph PowerShell SDK, Log Analytics / Microsoft Sentinel (KQL).
