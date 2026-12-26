function Test-MpCAInvIdentity15 {
    [MaesterTest(Id='MP.CA.Inv.Identity-15',Title='External identities and guests',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/external-identities-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'IdentityProvider.Read.All', 'User.Read.All', 'Domain.Read.All'
    try {
        $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
        if ($default.Count -ne 1) { throw 'Expected one cross-tenant default policy.' }
        $providerError = $null
        $providers = @()
        try { $providers = @(Read-CAInvGraph -Uri 'identity/identityProviders' -ApiVersion v1.0) }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $providerError = $_.Exception.Message
        }
        $federationError = $null
        $federations = @()
        try { $federations = @(Read-CAInvGraph -Uri 'directory/federationConfigurations/graph.samlOrWsFedExternalDomainFederation' -ApiVersion v1.0) }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $federationError = $_.Exception.Message
        }
        $guests = @(Read-CAInvDirectoryUser | Where-Object userType -eq Guest)
        # Learn: Graph lists the built-in providers of every tenant with the ones that were added, and lists federations with SAML or WS-Fed elsewhere.
        $added = @($providers | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -notlike '*builtInIdentityProvider' })
        $providerNames = @($added | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default (Get-CAInvProperty -InputObject $_ -Path 'name' -Default '')) } | Where-Object { $_ })
        $federationRows = @($federations | ForEach-Object {
                $protocol = if ([string](Get-CAInvProperty -InputObject $_ -Path 'preferredAuthenticationProtocol' -Default '') -eq 'saml') { 'SAML' } else { 'WS-Fed' }
                $domains = @(Get-CAInvProperty -InputObject $_ -Path 'domains' -Default @() | ForEach-Object { [string]$_.id } | Where-Object { $_ })
                $name = [string](Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default (Get-CAInvProperty -InputObject $_ -Path 'id' -Default ''))
                $detail = (@($protocol) + @(if ($domains.Count -gt 0) { $domains -join ', ' })) -join ': '
                "$name ($detail)"
            })
        $federationText = if ($federationError) { "Not read: $federationError" } elseif ($federationRows.Count -gt 0) { $federationRows -join ', ' } else { 'None configured' }
        $rows = @(
            [pscustomobject]@{ Item = 'Guests'; Value = $guests.Count }
            [pscustomobject]@{ Item = 'Added identity providers, such as Google'; Value = $(if ($providerError) { "Not read: $providerError" } elseif ($providerNames.Count -gt 0) { $providerNames } else { 'None configured' }) }
            [pscustomobject]@{ Item = 'Federations with SAML or WS-Fed'; Value = $federationText }
            [pscustomobject]@{ Item = 'Trust MFA from other tenants by default'; Value = ((Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true) }
            [pscustomobject]@{ Item = 'Trust compliant devices from other tenants by default'; Value = ((Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true) }
            [pscustomobject]@{ Item = 'Trust hybrid joined devices from other tenants by default'; Value = ((Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true) }
        )
        $providerText = if ($providerError) { 'its external identity providers could not be read' } elseif ($added.Count -eq 0) { 'no added identity providers' } else { Format-CAInvCount $added.Count 'added identity provider' }
        $federationPart = if ($federationError) { '' } elseif ($federations.Count -eq 0) { ' and no federation with SAML or WS-Fed' } else { " and $(Format-CAInvCount $federations.Count 'federation with SAML or WS-Fed')" }
        $fixes = @(
            if ($providerError) { 'To see the identity providers, give the account that runs Maester `IdentityProvider.Read.All`.' }
            if ($federationError) { 'To see the federations, give the account that runs Maester `Domain.Read.All`.' }
        )
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $guests.Count 'guest') and $providerText$federationPart. Other tenants are $(if ($default[0].inboundTrust.isMfaAccepted -eq $true) { 'trusted' } else { 'not trusted' }) for MFA by default." -Table $rows -Evidence ([pscustomobject]@{
            GuestCount=$guests.Count; IdentityProviders=$providers; Federations=@($federations | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; issuerUri = $_.issuerUri; preferredAuthenticationProtocol = $_.preferredAuthenticationProtocol; domains = @($_.domains | ForEach-Object { $_.id }) } }); DefaultInboundTrust=$default[0].inboundTrust
        }) -Fix $(if ($fixes.Count -gt 0) { (@('Nothing to fix: this check only lists.') + $fixes) -join ' ' } else { 'Nothing to fix: this check only lists. `MP.CA.Inv.Identity-14` judges the trust in partner tenants.' })
    }
    # Investigate lets Complete-CAInvTest pass the inventory skip through and turn a read error into Skipped.
    catch { Complete-CAInvTest -Investigate -Summary "External identity inventory incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
