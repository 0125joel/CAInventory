function Test-MpCaiIdentity14 {
    [MaesterTest(Id='MP.CAI.Identity-14',Title='Cross-tenant trusts external MFA or device',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CaiIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'The successfully read user inventory contains no guests; partner trust review is not applicable.' }
        $partners = @(Read-CaiGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $trusting = @($partners | Where-Object {
            (Get-CaiProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CaiProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CaiProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        })
        if ($trusting.Count -gt 0) { return Complete-CaiTest -Investigate -Summary 'Confirm whether each partner should be trusted for external MFA, compliant-device or hybrid-joined-device claims. This is an organizational trust choice.' -Evidence $trusting }
        Complete-CaiTest -Passed $true -Summary "None of $($partners.Count) explicit partners accepts external MFA/device claims. This does not evaluate inherited default trust or prove complete guest coverage." -Evidence $partners
    }
    catch { Complete-CaiTest -Investigate -Summary "Cross-tenant partner trust review unavailable: $($_.Exception.Message)" }
}
