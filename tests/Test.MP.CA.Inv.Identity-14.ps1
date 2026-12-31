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
        # The default setting applies to every organization without its own setting, so it is read always.
        $defaultTrust = $null
        $defaultError = $null
        try {
            $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)[0]
            $defaultTrust = Get-CAInvProperty -InputObject $default -Path 'inboundTrust' -Default $null
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $defaultError = $_.Exception.Message
        }
        $evidence = [pscustomobject]@{ externalUserCount = $external.Count; partners = $partners; defaultTrust = $defaultTrust }
        $facts = [ordered]@{}
        $facts['Default setting'] = if ($defaultError) { 'Not read: the default setting could not be read, so its trust is not known. Partners that follow it are not judged.' }
            else { 'It applies to every organization without its own setting. `MP.CA.Inv.Identity-15` lists it too.' }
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
        # Own trust: the partner has its own value true for a claim. Only own trust is a partner finding; a value that follows the default is covered by the default row.
        function Test-OwnTrust($partner) { @($claims | Where-Object { (Get-CAInvProperty -InputObject $partner -Path "inboundTrust.$_" -Default $null) -eq $true }).Count -gt 0 }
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
        function Get-DefaultCell($Name) {
            if ($defaultError) { return 'Not read' }
            $value = Get-CAInvProperty -InputObject $defaultTrust -Path $Name -Default $null
            if ($null -eq $value) { 'Not set' } elseif ([bool]$value) { 'Yes' } else { 'No' }
        }
        # The default row comes first in the table: it is the trust of every organization without its own setting.
        $defaultRow = [pscustomobject][ordered]@{
            'Partner tenant' = 'Default settings (every other organization)'
            'Accepts MFA' = Get-DefaultCell 'isMfaAccepted'
            'Accepts compliant device' = Get-DefaultCell 'isCompliantDeviceAccepted'
            'Accepts hybrid joined device' = Get-DefaultCell 'isHybridAzureADJoinedDeviceAccepted'
        }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-14'
        function Test-Accepted($partner) { $accepted.Names.Contains([string](Get-CAInvProperty -InputObject $partner -Path 'tenantId' -Default '')) }
        $ownTrusting = @($partners | Where-Object { Test-OwnTrust $_ })
        $open = @($ownTrusting | Where-Object { -not (Test-Accepted $_) })
        $acceptedCount = $ownTrusting.Count - $open.Count
        $unknown = @($partners | Where-Object { Test-Unknown $_ })
        $defaultUnknown = $defaultError -or @($claims | Where-Object { $null -eq (Get-CAInvProperty -InputObject $defaultTrust -Path $_ -Default $null) }).Count -gt 0
        # The first row sets the columns, so the default row has the column Accepted too when a partner is accepted.
        if ($acceptedCount -gt 0) { $defaultRow | Add-Member -NotePropertyName Accepted -NotePropertyValue '' }
        $relevant = @($partners | Where-Object { $partner = $_; @($claims | Where-Object { (Get-Claim $partner $_).Value -ne $false }).Count -gt 0 })
        if ($relevant.Count -eq 0) { $relevant = $partners }
        $rows = @($defaultRow) + @($relevant | ForEach-Object {
            $value = if ($acceptedCount -gt 0 -and (Test-OwnTrust $_)) { if (Test-Accepted $_) { 'Yes' } else { 'No' } }
            Get-PartnerRow $_ $value
        })
        if ($accepted.Note) { $facts['Acceptance entries'] = $accepted.Note.Trim() }
        $defaultMfa = ($null -eq $defaultError) -and ((Get-CAInvProperty -InputObject $defaultTrust -Path 'isMfaAccepted' -Default $null) -eq $true)
        $defaultDevice = ($null -eq $defaultError) -and (((Get-CAInvProperty -InputObject $defaultTrust -Path 'isCompliantDeviceAccepted' -Default $null) -eq $true) -or ((Get-CAInvProperty -InputObject $defaultTrust -Path 'isHybridAzureADJoinedDeviceAccepted' -Default $null) -eq $true))

        # A proven gap in the default setting: MFA from every organization without its own setting. It wins over Investigate and over unknown partners.
        if ($defaultMfa) {
            $fix = Format-CAInvFix -Goal 'stop trusting MFA from every organization that has no setting of its own.' -Steps @(
                'First keep the trust for each partner you need. Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Organizational settings**, add or select the partner, open **Inbound access** > **Trust settings**, select **Customize settings** and select **Trust multifactor authentication from Microsoft Entra tenants**. A partner that follows the default shows (default) in the table.'
                'Then go to **Default settings**, select **Edit inbound defaults** > **Trust settings** and clear **Trust multifactor authentication from Microsoft Entra tenants**.'
            ) -WatchOut 'Guests of an organization without its own setting must then register for MFA in your tenant when a policy asks them for MFA.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'Your default cross-tenant setting trusts MFA from every organization that has no setting of its own.' -Table $rows -Fact $facts -Expected 'The default setting does not trust MFA from other organizations. Only partner organizations you know and trust are accepted for MFA.' -Evidence $evidence -Fix $fix
        }
        if ($defaultDevice) {
            if ($open.Count -gt 0) { $facts['Partners'] = "$(Format-CAInvCount $open.Count 'partner organization') with its own trust also $(if ($open.Count -eq 1) { 'needs' } else { 'need' }) your decision." }
            $fix = Format-CAInvFix -Goal 'decide whether you trust compliant or hybrid joined devices from every organization that has no setting of its own.' -Steps @(
                'Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Default settings** and select **Edit inbound defaults** > **Trust settings**.'
                'Keep the device claims there only when you trust the device management of those organizations on purpose. Otherwise clear them there, and add the partners you need under **Organizational settings**.'
            ) -WatchOut 'A policy that asks for a managed device then blocks guests of an organization without its own setting.' -Link $link
            return Complete-CAInvTest -Investigate -Summary 'Your default cross-tenant setting trusts compliant or hybrid joined devices from every organization that has no setting of its own. Only you can confirm that trust.' -Table $rows -Fact $facts -Expected 'Only partner organizations you know and trust are accepted for MFA, compliant device or hybrid joined device claims.' -Evidence $evidence -Fix $fix
        }
        if ($open.Count -gt 0) {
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
        if ($defaultUnknown -or $unknown.Count -gt 0) {
            $summary = if ($unknown.Count -gt 0) { "$(Format-CAInvCount $unknown.Count 'partner organization') $(if ($unknown.Count -eq 1) { 'follows' } else { 'follow' }) the default setting, which could not be read or has no value, so its trust is not known." }
                else { 'The default setting could not be read or has no value, so it is not known whether it trusts every other organization.' }
            return Complete-CAInvTest -Skipped -SkipReason 'Default setting not read' -Summary $summary -Table $rows -Fact $facts -Evidence $evidence -Fix $(if ($defaultError) { Get-CAInvReadFix -Permission $permission } else { Format-CAInvFix -Goal 'give every setting of the default a value.' -Steps @('Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Default settings** and check the trust settings.') -Link $link })
        }
        if ($ownTrusting.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "Your tenant accepts MFA or device claims from $(Format-CAInvCount $ownTrusting.Count 'partner organization'), and you accepted $(if ($ownTrusting.Count -eq 1) { 'it' } else { 'each of them' })." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $passedSummary = if ($partners.Count -eq 0) { 'You have no settings for partner organizations, and the default setting trusts no MFA or device claim.' }
            else { "None of your $(Format-CAInvCount $partners.Count 'partner organization') has its own trust for MFA or device claims, and the default setting trusts none either." }
        Complete-CAInvTest -Passed $true -Summary $passedSummary -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Cross-tenant partner trust review unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
