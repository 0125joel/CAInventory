function Test-MpCAInvIdentity15 {
    [MaesterTest(Id='MP.CA.Inv.Identity-15',Title='External identities and guests',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/external-identities-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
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
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        $providerNames = @($providers | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default (Get-CAInvProperty -InputObject $_ -Path 'name' -Default '')) } | Where-Object { $_ })
        $rows = @(
            [pscustomobject]@{ Item = 'Guests'; Value = $guests.Count }
            [pscustomobject]@{ Item = 'Identity providers'; Value = $(if ($providerError) { "Not read: $providerError" } elseif ($providerNames.Count -gt 0) { $providerNames } else { 'None configured' }) }
            [pscustomobject]@{ Item = 'Trust MFA from other tenants by default'; Value = ((Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true) }
            [pscustomobject]@{ Item = 'Trust compliant devices from other tenants by default'; Value = ((Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true) }
            [pscustomobject]@{ Item = 'Trust hybrid joined devices from other tenants by default'; Value = ((Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true) }
        )
        $providerText = if ($providerError) { "its external identity providers could not be read ($providerError)" } else { Format-CAInvCount $providers.Count 'external identity provider' }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $guests.Count 'guest') and $providerText. Other tenants are $(if ($default[0].inboundTrust.isMfaAccepted -eq $true) { 'trusted' } else { 'not trusted' }) for MFA by default." -Table $rows -Evidence ([pscustomobject]@{
            GuestCount=$guests.Count; IdentityProviders=$providers; DefaultInboundTrust=$default[0].inboundTrust
        })
    }
    # Investigate lets Complete-CAInvTest pass the inventory skip through and turn a read error into Skipped.
    catch { Complete-CAInvTest -Investigate -Summary "External identity inventory incomplete: $($_.Exception.Message)" }
}
