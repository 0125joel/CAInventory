function Test-MpCAInvIdentity14 {
    [MaesterTest(Id='MP.CA.Inv.Identity-14',Title='Trust in MFA and devices of partner tenants reviewed',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All'
    $link = [ordered]@{ 'Manage cross-tenant access settings' = 'https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration' }
    try {
        # An external member, for example from cross-tenant synchronization, uses the trust like a guest.
        $external = @(Read-CAInvDirectoryUser | Where-Object { (Get-CAInvUserGuestType -User $_) -in 'b2bCollaborationGuest', 'b2bCollaborationMember' })
        if ($external.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Your tenant has no external users with an account, so there is nobody to judge partner trust for.' -Evidence ([pscustomobject]@{ externalUserCount = 0 }) -Fix 'Nothing to fix: there is no external user to judge.' }
        $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $claims = 'isMfaAccepted', 'isCompliantDeviceAccepted', 'isHybridAzureADJoinedDeviceAccepted'
        # A partner without its own value for a claim follows the default setting.
        $needsDefault = @($partners | Where-Object { $partner = $_; @($claims | Where-Object { $null -eq (Get-CAInvProperty -InputObject $partner -Path "inboundTrust.$_" -Default $null) }).Count -gt 0 })
        $defaultTrust = $null
        $defaultError = $null
        if ($needsDefault.Count -gt 0) {
            try {
                $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)[0]
                $defaultTrust = Get-CAInvProperty -InputObject $default -Path 'inboundTrust' -Default $null
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $defaultError = $_.Exception.Message
            }
        }
        $evidence = [pscustomobject]@{ externalUserCount = $external.Count; partners = $partners; defaultTrust = $defaultTrust }
        $facts = [ordered]@{ 'Not judged' = 'The default setting, which applies to every other organization and to a partner without its own setting. `MP.CA.Inv.Identity-15` lists it.' }
        function Get-Claim($partner, $Name) {
            $own = Get-CAInvProperty -InputObject $partner -Path "inboundTrust.$Name" -Default $null
            if ($null -ne $own) { return [pscustomobject]@{ Value = [bool]$own; Inherited = $false } }
            $value = Get-CAInvProperty -InputObject $defaultTrust -Path $Name -Default $null
            [pscustomobject]@{ Value = $(if ($null -eq $value) { $null } else { [bool]$value }); Inherited = $true }
        }
        function Get-Cell($partner, $Name) {
            $claim = Get-Claim $partner $Name
            if ($null -eq $claim.Value) { return 'Default setting, not read' }
            $text = if ($claim.Value) { 'Yes' } else { 'No' }
            if ($claim.Inherited) { "$text (default)" } else { $text }
        }
        function Test-Trusts($partner) { @($claims | Where-Object { (Get-Claim $partner $_).Value -eq $true }).Count -gt 0 }
        function Test-Unknown($partner) { @($claims | Where-Object { $null -eq (Get-Claim $partner $_).Value }).Count -gt 0 }
        function Get-PartnerRow($partner, $Accepted) {
            $row = [ordered]@{
                'Partner tenant' = [string](Get-CAInvProperty -InputObject $partner -Path 'tenantId' -Default '')
                'Accepts MFA' = Get-Cell $partner 'isMfaAccepted'
                'Accepts compliant device' = Get-Cell $partner 'isCompliantDeviceAccepted'
                'Accepts hybrid joined device' = Get-Cell $partner 'isHybridAzureADJoinedDeviceAccepted'
            }
            if ($Accepted) { $row['Accepted'] = $Accepted }
            [pscustomobject]$row
        }
        $trusting = @($partners | Where-Object { Test-Trusts $_ })
        $unknown = @($partners | Where-Object { Test-Unknown $_ })
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-14'
        function Test-Accepted($partner) { $accepted.Names.Contains([string](Get-CAInvProperty -InputObject $partner -Path 'tenantId' -Default '')) }
        $open = @($trusting | Where-Object { -not (Test-Accepted $_) })
        $acceptedCount = $trusting.Count - $open.Count
        if ($accepted.Note) { $facts['Acceptance entries'] = $accepted.Note.Trim() }
        if ($open.Count -eq 0 -and $unknown.Count -gt 0) {
            $fix = if ($defaultError) { Get-CAInvReadFix -Permission $permission } else { Format-CAInvFix -Goal 'give every setting of the default a value.' -Steps @('Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Default settings** and check the trust settings.') -Link $link }
            return Complete-CAInvTest -Skipped -SkipReason 'Default setting not read' -Summary "$(Format-CAInvCount $unknown.Count 'partner organization') $(if ($unknown.Count -eq 1) { 'follows' } else { 'follow' }) the default setting, which could not be read or has no value, so its trust is not known." -Table @($partners | ForEach-Object { Get-PartnerRow $_ }) -Fact $facts -Evidence $evidence -Fix $fix
        }
        if ($trusting.Count -gt 0) {
            $rows = @($trusting | ForEach-Object { Get-PartnerRow $_ $(if ($acceptedCount -gt 0) { if (Test-Accepted $_) { 'Yes' } else { 'No' } }) })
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
                'You do not trust it, or the cooperation ended: go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Organizational settings**, open the inbound access of the partner, select **Trust settings** and clear the claims. If the table shows (default) for it, first select **Customize settings** so the partner gets its own trust, then clear the claims.'
                $trustStep
            ) -WatchOut 'Without the trust their users do MFA in your tenant. A policy that asks them for a managed device blocks them.' -Link $link
            return Complete-CAInvTest -Investigate -Summary "Your tenant accepts MFA or device claims from $(Format-CAInvCount $open.Count 'partner organization'). Only you can confirm that trust." -Table $rows -Fact $facts -Expected 'Only partner organizations you know and trust are accepted for MFA, compliant device or hybrid joined device claims.' -Evidence $evidence -Fix $fix
        }
        $passedSummary = if ($partners.Count -eq 0) { 'You have no settings for partner organizations, so none has its own trust for MFA or device claims.' }
            else { "None of your $(Format-CAInvCount $partners.Count 'partner organization') has its own trust for MFA or device claims." }
        Complete-CAInvTest -Passed $true -Summary $passedSummary -Table @($partners | ForEach-Object { Get-PartnerRow $_ }) -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Cross-tenant partner trust review unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
