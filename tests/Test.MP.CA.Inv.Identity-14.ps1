function Test-MpCAInvIdentity14 {
    [MaesterTest(Id='MP.CA.Inv.Identity-14',Title='Trust in MFA and devices of partner tenants reviewed',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All'
    $link = [ordered]@{ 'Manage cross-tenant access settings' = 'https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration' }
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Your tenant has no guests, so partner trust does not apply.' -Evidence ([pscustomobject]@{ guestCount = 0 }) -Fix 'Nothing to fix: there is no guest to judge.' }
        $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $trusting = @($partners | Where-Object {
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        })
        $evidence = [pscustomobject]@{ guestCount = $guests.Count; partners = $partners }
        $facts = [ordered]@{ 'Not judged' = 'The default setting for all other organizations is not part of this check.' }
        function Get-PartnerRow($partner, $Accepted) {
            $row = [ordered]@{
                'Partner tenant' = [string](Get-CAInvProperty -InputObject $partner -Path 'tenantId' -Default '')
                'Accepts MFA' = ((Get-CAInvProperty -InputObject $partner -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true)
                'Accepts compliant device' = ((Get-CAInvProperty -InputObject $partner -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true)
                'Accepts hybrid joined device' = ((Get-CAInvProperty -InputObject $partner -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true)
            }
            if ($Accepted) { $row['Accepted'] = $Accepted }
            [pscustomobject]$row
        }
        if ($trusting.Count -gt 0) {
            $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-14'
            function Test-Accepted($partner) { $accepted.Names.Contains([string](Get-CAInvProperty -InputObject $partner -Path 'tenantId' -Default '')) }
            $open = @($trusting | Where-Object { -not (Test-Accepted $_) })
            $acceptedCount = $trusting.Count - $open.Count
            $rows = @($trusting | ForEach-Object { Get-PartnerRow $_ $(if ($acceptedCount -gt 0) { if (Test-Accepted $_) { 'Yes' } else { 'No' } }) })
            if ($accepted.Note) { $facts['Acceptance entries'] = $accepted.Note.Trim() }
            if ($open.Count -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary "Your tenant accepts MFA or device claims from $(Format-CAInvCount $trusting.Count 'partner organization'), and you accepted $(if ($trusting.Count -eq 1) { 'it' } else { 'each of them' })." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
            }
            if ($acceptedCount -gt 0) { $facts['Accepted'] = "$(Format-CAInvCount $acceptedCount 'other partner organization') that you accepted in CAInventory.AcceptedFindings $(if ($acceptedCount -eq 1) { 'is' } else { 'are' }) not counted." }
            $ids = @($open | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'tenantId' -Default '') })
            $today = [datetime]::UtcNow.ToString('yyyy-MM-dd')
            $entry = @($ids | Select-Object -First 3 | ForEach-Object { '`MP.CA.Inv.Identity-14|{0}={1}`' -f $_, $today }) -join ', '
            $trustStep = if ($ids.Count -eq 1) { "You trust it: add $entry to ``CAInventory.AcceptedFindings``, with today's date. It is valid for 365 days." }
            else { "For each partner you trust, add its entry to ``CAInventory.AcceptedFindings``: $entry$(if ($ids.Count -gt 3) { ', and the same for the other ids in the table' }). It is valid for 365 days." }
            $fix = Format-CAInvFix -Goal "decide for $(Format-CAInvCount $open.Count 'partner organization') in the table whether you trust how it does MFA and manages devices." -Steps @(
                "Ask who $(Format-CAInvFixName $ids) $(if ($ids.Count -eq 1) { 'is' } else { 'are' }) and whether you still work together. Trust means your policy takes their check instead of doing its own."
                'You do not trust it, or the cooperation ended: go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Organizational settings**, open the inbound access of the partner, select **Trust settings** and clear the claims.'
                $trustStep
            ) -WatchOut 'Without the trust their users do MFA in your tenant. A policy that asks them for a managed device blocks them.' -Link $link
            return Complete-CAInvTest -Investigate -Summary "Your tenant accepts MFA or device claims from $(Format-CAInvCount $open.Count 'partner organization'). Only you can confirm that trust." -Table $rows -Fact $facts -Expected 'Only partner organizations you know and trust are accepted for MFA, compliant device or hybrid joined device claims.' -Evidence $evidence -Fix $fix
        }
        $passedSummary = if ($partners.Count -eq 0) { 'You have no partner organization settings, so no partner is trusted for MFA or device claims.' }
            else { "None of your $(Format-CAInvCount $partners.Count 'partner organization') is trusted for MFA or device claims." }
        Complete-CAInvTest -Passed $true -Summary $passedSummary -Table @($partners | ForEach-Object { Get-PartnerRow $_ }) -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Cross-tenant partner trust review unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
