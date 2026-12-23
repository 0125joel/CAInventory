function Test-MpCAInvIdentity14 {
    [MaesterTest(Id='MP.CA.Inv.Identity-14',Title='Trust in MFA and devices of partner tenants reviewed',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Your tenant has no guests, so partner trust does not apply.' }
        $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $trusting = @($partners | Where-Object {
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        })
        if ($trusting.Count -gt 0) {
            $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-14'
            function Test-Accepted($partner) { $accepted.Names.Contains([string](Get-CAInvProperty -InputObject $partner -Path 'tenantId' -Default '')) }
            $open = @($trusting | Where-Object { -not (Test-Accepted $_) })
            $acceptedCount = $trusting.Count - $open.Count
            $rows = @($trusting | ForEach-Object {
                $row = [ordered]@{
                    'Partner tenant' = [string](Get-CAInvProperty -InputObject $_ -Path 'tenantId' -Default '')
                    'Accepts MFA' = ((Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true)
                    'Accepts compliant device' = ((Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true)
                    'Accepts hybrid joined device' = ((Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true)
                }
                if ($acceptedCount -gt 0) { $row['Accepted'] = if (Test-Accepted $_) { 'Yes' } else { 'No' } }
                [pscustomobject]$row
            })
            if ($open.Count -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary "Your tenant accepts MFA or device claims from $(Format-CAInvCount $trusting.Count 'partner organization'), and you accepted $(if ($trusting.Count -eq 1) { 'it' } else { 'each of them' }) in CAInventory.AcceptedFindings. The default setting for all other organizations is not part of this check.$($accepted.Note)" -Table $rows -Evidence $trusting
            }
            $acceptedNote = if ($acceptedCount -gt 0) { " $(Format-CAInvCount $acceptedCount 'other partner organization') that you accepted in CAInventory.AcceptedFindings $(if ($acceptedCount -eq 1) { 'is' } else { 'are' }) not counted." } else { '' }
            return Complete-CAInvTest -Investigate -Summary "Your tenant accepts MFA or device claims from $(Format-CAInvCount $open.Count 'partner organization'). That is a trust choice only you can confirm.$acceptedNote$($accepted.Note)" -Table $rows -Expected 'Only partner organizations you know and trust are accepted for MFA, compliant device or hybrid joined device claims.' -Evidence $trusting
        }
        $passedSummary = if ($partners.Count -eq 0) { 'You have no partner organization settings, so no partner is trusted for MFA or device claims.' }
            else { "None of your $(Format-CAInvCount $partners.Count 'partner organization') is trusted for MFA or device claims." }
        $passedSummary += ' The default setting for all other organizations is not part of this check.'
        Complete-CAInvTest -Passed $true -Summary $passedSummary -Evidence $partners
    }
    catch { Complete-CAInvTest -Investigate -Summary "Cross-tenant partner trust review unavailable: $($_.Exception.Message)" }
}
