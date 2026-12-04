BeforeAll {
    $scriptPath = Join-Path $PSScriptRoot '..' 'Invoke-EntraUserClassification.ps1'
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw ($errors | Out-String) }
    foreach ($name in 'Get-IdentitySignal', 'Get-EntraObjectClassification') {
        $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    $domains = @('contoso.com', 'contoso.onmicrosoft.com')
    function New-TestUser($type, $issuers, $creation = $null, $state = $null) {
        [pscustomobject]@{
            UserType = $type
            Identities = @($issuers | ForEach-Object { [pscustomobject]@{ Issuer = $_ } })
            CreationType = $creation
            ExternalUserState = $state
        }
    }
}

Describe 'CSV reporting contract' {
    BeforeAll {
        Import-Module Microsoft.Graph.Authentication
        Import-Module Microsoft.Graph.Users
        Import-Module Microsoft.Graph.Identity.DirectoryManagement
    }
    It 'exports the existing fields and preserves the raw identity for an uncertain result' {
        Mock Connect-MgGraph {}
        Mock Get-MgDomain { [pscustomobject]@{ Id = 'contoso.com'; IsVerified = $true } }
        Mock Get-MgUser {
            [pscustomobject]@{
                DisplayName = 'Example'; UserPrincipalName = 'example@contoso.com'; UserType = 'Member'
                CreationType = $null; ExternalUserState = $null; OnPremisesSyncEnabled = $false
                Identities = @([pscustomobject]@{ SignInType = 'federated'; Issuer = ''; IssuerAssignedId = 'example' })
            }
        }
        $output = Join-Path $TestDrive 'report.csv'
        & $scriptPath -OutputPath $output
        $row = Import-Csv $output
        @($row.PSObject.Properties.Name) | Should -Be @('DisplayName', 'UserPrincipalName', 'UserType', 'CreationType', 'ExternalUserState', 'OnPremisesSyncEnabled', 'Classification', 'Identities')
        $row.Classification | Should -Be 'Uncertain Member'
        $row.Identities | Should -Be 'federated||example'
    }
}

Describe 'Identity classification' {
    It 'recognises host and external signals for <Issuer>' -ForEach @(
        @{ Issuer = 'CONTOSO.COM'; Expected = 'Host' }
        @{ Issuer = 'ExternalAzureAD'; Expected = 'External' }
        @{ Issuer = 'MicrosoftAccount'; Expected = 'External' }
        @{ Issuer = 'live.com'; Expected = 'External' }
        @{ Issuer = 'mail'; Expected = 'External' }
        @{ Issuer = 'google.com'; Expected = 'External' }
        @{ Issuer = 'facebook.com'; Expected = 'External' }
        @{ Issuer = 'partner.example'; Expected = 'External' }
        @{ Issuer = 'https://id.partner.example/issuer'; Expected = 'External' }
    ) {
        Get-IdentitySignal -Identities @([pscustomobject]@{ Issuer = $Issuer }) -HostDomains $domains | Should -Be $Expected
    }

    It 'does not infer a host issuer from <Label>' -ForEach @(
        @{ Label = 'no identities'; Issuers = @() }
        @{ Label = 'blank issuer'; Issuers = @('') }
        @{ Label = 'unrecognised issuer'; Issuers = @('unrecognised') }
        @{ Label = 'malformed issuer'; Issuers = @('???...') }
        @{ Label = 'host and external'; Issuers = @('contoso.com', 'google.com') }
        @{ Label = 'external and host'; Issuers = @('google.com', 'contoso.com') }
        @{ Label = 'host and blank'; Issuers = @('contoso.com', '') }
        @{ Label = 'external and unrecognised'; Issuers = @('google.com', 'unrecognised') }
    ) {
        $user = New-TestUser 'Member' $Issuers
        Get-EntraObjectClassification -User $user -HostDomains $domains | Should -Be 'Uncertain Member'
    }

    It 'recognises a pending <Type> invitation even when issuer is the host domain' -ForEach @(
        @{ Type = 'Guest'; Expected = 'Likely B2B Guest' }
        @{ Type = 'Member'; Expected = 'Likely B2B Member' }
    ) {
        $user = New-TestUser $Type @('contoso.com') 'Invitation' 'Pending Acceptance'
        Get-EntraObjectClassification -User $user -HostDomains $domains | Should -Be $Expected
    }

    It 'uses pending invitation state when creation type is missing' {
        $user = New-TestUser 'Guest' @('contoso.com') $null 'Pending Acceptance'
        Get-EntraObjectClassification -User $user -HostDomains $domains | Should -Be 'Likely B2B Guest'
    }

    It 'retains an external signal for multiple recognised external identities' {
        $user = New-TestUser 'Guest' @('google.com', 'facebook.com')
        Get-EntraObjectClassification -User $user -HostDomains $domains | Should -Be 'B2B Guest'
    }

    It 'preserves the existing classifications for <Type> and <Issuer>' -ForEach @(
        @{ Type = 'Member'; Issuer = 'contoso.com'; Expected = 'Internal Member' }
        @{ Type = 'Guest'; Issuer = 'contoso.com'; Expected = 'Internal Guest' }
        @{ Type = 'Member'; Issuer = 'google.com'; Expected = 'B2B Member' }
        @{ Type = 'Guest'; Issuer = 'google.com'; Expected = 'B2B Guest' }
        @{ Type = 'Guest'; Issuer = ''; Expected = 'Uncertain Guest' }
        @{ Type = $null; Issuer = 'contoso.com'; Expected = 'Unknown' }
    ) {
        $user = New-TestUser $Type @($Issuer)
        Get-EntraObjectClassification -User $user -HostDomains $domains | Should -Be $Expected
    }
}
