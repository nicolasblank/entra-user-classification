# Entra User Classification

**Version 1.0**

This repository contains a PowerShell script that exports Entra ID users and applies a simple heuristic classification to help distinguish internal accounts from likely B2B accounts.

The script connects to Microsoft Graph, reads verified tenant domains, evaluates each user's identities and invitation signals, and writes the results to a CSV file.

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
