function Test-MpCAInvIdentity14 {
    [MaesterTest(Id='MP.CA.Inv.Identity-14',Title='Cross-tenant trusts external MFA or device',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'The successfully read user inventory contains no guests; partner trust review is not applicable.' }
        $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $trusting = @($partners | Where-Object {
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        })
        if ($trusting.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary 'Confirm whether each partner should be trusted for external MFA, compliant-device or hybrid-joined-device claims. This is an organizational trust choice.' -Evidence $trusting }
        Complete-CAInvTest -Passed $true -Summary "None of $($partners.Count) explicit partners accepts external MFA/device claims. This does not evaluate inherited default trust or prove complete guest coverage." -Evidence $partners
    }
    catch { Complete-CAInvTest -Investigate -Summary "Cross-tenant partner trust review unavailable: $($_.Exception.Message)" }
}
