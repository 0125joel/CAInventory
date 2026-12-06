function Test-MpCAInvIdentity15 {
    [MaesterTest(Id='MP.CA.Inv.Identity-15',Title='External identities and guests',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/external-identities-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
        if ($default.Count -ne 1) { throw 'Expected one cross-tenant default policy.' }
        $providers = @(Read-CAInvGraph -Uri 'identity/identityProviders' -ApiVersion v1.0)
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        Complete-CAInvTest -Passed $true -Summary 'External identity providers, cross-tenant default inbound trust and guest count inventoried only; no trust/design approval is implied.' -Evidence ([pscustomobject]@{
            GuestCount=$guests.Count; IdentityProviders=$providers; DefaultInboundTrust=$default[0].inboundTrust
        })
    }
    catch { Complete-CAInvTest -Investigate -Summary "External identity inventory incomplete: $($_.Exception.Message)" }
}
