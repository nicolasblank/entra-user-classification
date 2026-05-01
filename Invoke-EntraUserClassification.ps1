#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Identity.DirectoryManagement

[CmdletBinding()]
param(
    [string]$OutputPath = './entra-user-classification.csv'
)

function Get-IdentitySignal {
    param(
        [object[]]$Identities,
        [string[]]$HostDomains
    )

    if (-not $Identities -or $Identities.Count -eq 0) {
        return 'Unknown'
    }

    $knownExternalIssuers = @(
        'google.com',
        'facebook.com',
        'live.com'
    )

    foreach ($identity in $Identities) {
        $issuer = $identity.Issuer
        if ([string]::IsNullOrWhiteSpace($issuer)) {
            continue
        }

        if ($HostDomains -contains $issuer) {
            continue
        }

        if ($knownExternalIssuers -contains $issuer -or $issuer -match '^https?://' -or $issuer -match '\.') {
            return 'External'
        }
    }

    return 'Host'
}

function Get-EntraObjectClassification {
    param(
        [object]$User,
        [string[]]$HostDomains
    )

    $identitySignal = Get-IdentitySignal -Identities $User.Identities -HostDomains $HostDomains
    $hasInvitationEvidence = $User.CreationType -eq 'Invitation' -or $null -ne $User.ExternalUserState

    switch ($User.UserType) {
        'Member' {
            if ($identitySignal -eq 'External') { return 'B2B Member' }
            elseif ($identitySignal -eq 'Host' -and -not $hasInvitationEvidence) { return 'Internal Member' }
            elseif ($hasInvitationEvidence) { return 'Likely B2B Member' }
            else { return 'Uncertain Member' }
        }
        'Guest' {
            if ($identitySignal -eq 'External') { return 'B2B Guest' }
            elseif ($hasInvitationEvidence) { return 'Likely B2B Guest' }
            elseif ($identitySignal -eq 'Host') { return 'Internal Guest' }
            else { return 'Uncertain Guest' }
        }
        default {
            return 'Unknown'
        }
    }
}

Connect-MgGraph -Scopes 'User.Read.All', 'Directory.Read.All'

$hostDomains = Get-MgDomain |
    Where-Object { $_.IsVerified } |
    Select-Object -ExpandProperty Id

$properties = @(
    'id',
    'displayName',
    'userPrincipalName',
    'userType',
    'creationType',
    'externalUserState',
    'onPremisesSyncEnabled',
    'identities'
)

$users = Get-MgUser -All -Property $properties

$results = foreach ($user in $users) {
    [pscustomobject]@{
        DisplayName           = $user.DisplayName
        UserPrincipalName     = $user.UserPrincipalName
        UserType              = $user.UserType
        CreationType          = $user.CreationType
        ExternalUserState     = $user.ExternalUserState
        OnPremisesSyncEnabled = $user.OnPremisesSyncEnabled
        Classification        = Get-EntraObjectClassification -User $user -HostDomains $hostDomains
        Identities            = ($user.Identities | ForEach-Object {
            if ($_.IssuerAssignedId) {
                "$($_.SignInType)|$($_.Issuer)|$($_.IssuerAssignedId)"
            }
            else {
                "$($_.SignInType)|$($_.Issuer)"
            }
        }) -join '; '
    }
}

$results |
    Sort-Object Classification, DisplayName |
    Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8