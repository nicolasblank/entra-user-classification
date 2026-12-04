# Entra User Classification

**Version 1.0.1**

This repository contains a PowerShell script that exports Entra ID users and applies a simple heuristic classification to help distinguish internal accounts from likely B2B accounts.

The script connects to Microsoft Graph, reads verified tenant domains, evaluates each user's identities and invitation signals, and writes the results to a CSV file.

Classification is a reporting heuristic, not proof of employment status or an access entitlement. Review the identity evidence and business context before making access changes. An external-looking domain or URI is treated as an external signal, not proof of who controls it. Mixed host and external identities, missing issuers and unrecognised issuer formats produce an unknown identity signal; invitation evidence can still lead to a likely B2B classification. Pending invitations can temporarily show the host domain; invitation evidence takes precedence over a host-only result.

Microsoft documents `ExternalAzureAD` and `Microsoft account` as identity-provider representations in the Entra user profile; their exact Graph issuer representations can differ. The script recognises `ExternalAzureAD`, `MicrosoftAccount`, `live.com`, `mail`, `google.com`, and `facebook.com` if present, alongside non-host domains and HTTP(S) issuer URIs. Unknown representations remain uncertain; this list is not an exhaustive Graph contract. See [B2B guest properties](https://learn.microsoft.com/en-us/entra/external-id/user-properties) and [Graph objectIdentity](https://learn.microsoft.com/en-us/graph/api/resources/objectidentity?view=graph-rest-1.0).

## Requirements

- PowerShell 7+
- Microsoft Graph PowerShell modules:
  - Microsoft.Graph.Authentication
  - Microsoft.Graph.Users
  - Microsoft.Graph.Identity.DirectoryManagement
- Graph permissions:
  - `User.Read.All`
  - `Directory.Read.All`

## Usage

```powershell
./Invoke-EntraUserClassification.ps1
```

Optional output path:

```powershell
./Invoke-EntraUserClassification.ps1 -OutputPath ./myusers.csv
```

The script exports a CSV file with the source user properties, derived classification, and flattened identity information.

## Output

The export includes:

- `DisplayName`
- `UserPrincipalName`
- `UserType`
- `CreationType`
- `ExternalUserState`
- `OnPremisesSyncEnabled`
- `Classification`
- `Identities`

This repository is intended to accompany a forthcoming article explaining the classification approach and its limitations.
