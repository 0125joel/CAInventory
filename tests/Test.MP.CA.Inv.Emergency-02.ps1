function Test-MpCAInvEmergency02 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-02',Title='Break-glass is cloud-only',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        $via = $null
        $ga = @(Get-CAInvPermanentGlobalAdminId -ViaGroup ([ref]$via))
        $evidence = @(foreach ($account in $accounts) {
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true); Enabled=$account.accountEnabled; PermanentGlobalAdmin=$(if ($account.id -in $ga) { $true } elseif ($account.id -in $via.Unproven) { 'Through a group' } elseif ($via.Unread.Count -gt 0) { 'Not known' } else { $false }) }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; 'Cloud-only' = -not $_.Synced; Enabled = ($_.Enabled -eq $true); 'Permanent Global Administrator' = $_.PermanentGlobalAdmin }
        })
        $expected = 'Every emergency account is cloud-only, enabled and has a permanent (not PIM-eligible) Global Administrator assignment.'
        $raw = [pscustomobject]@{ Accounts = $accounts; PermanentGlobalAdminIds = $ga; Assessment = $evidence }
        $synced = @($evidence | Where-Object Synced -eq $true)
        $disabled = @($evidence | Where-Object { $_.Synced -ne $true -and $_.Enabled -ne $true })
        $noGa = @($evidence | Where-Object { $_.Synced -ne $true -and $_.PermanentGlobalAdmin -is [bool] -and -not $_.PermanentGlobalAdmin })
        $review = @($evidence | Where-Object { $_.Enabled -ne $true -or ($_.PermanentGlobalAdmin -is [bool] -and -not $_.PermanentGlobalAdmin) })
        if ($synced.Count -gt 0 -or $review.Count -gt 0) {
            # Without PIM there is no PIM page: the role is assigned under Roles & admins.
            $pim = Test-CAInvPimAvailable
            $steps = @(
                if ($synced.Count -gt 0) { "Replace $(Format-CAInvFixName @($synced.User)): create a cloud-only account on .onmicrosoft.com with permanent Global Administrator and a security key, excluded from Conditional Access." }
                if ($synced.Count -gt 0) { 'Put the new account in `CAInventory.EmergencyAccountUpn` instead of the synchronized one, and take the old one out of Global Administrator.' }
                if ($disabled.Count -gt 0) { "Go to **Entra ID** > **Users**, open $(Format-CAInvFixName @($disabled.User)) and enable the account. Sign in once to test it." }
                if ($noGa.Count -gt 0 -and -not $pim) { "Go to **Entra ID** > **Roles & admins**, open **Global Administrator**, select **Add assignments** and add $(Format-CAInvFixName @($noGa.User))." }
                elseif ($noGa.Count -gt 0) { "Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and give $(Format-CAInvFixName @($noGa.User)) an **Active**, **Permanently assigned** Global Administrator assignment." }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'make every emergency account cloud-only, enabled and permanently Global Administrator.' -Steps $steps -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            $bad = @(@($synced.User) + @($review.User) | Select-Object -Unique)
            $affected = @($accounts | Where-Object { $_.userPrincipalName -in $bad } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            if ($synced.Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary "$($synced.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($synced.Count -eq 1) { 'is' } else { 'are' }) synchronized from on-premises." -Table $rows -Fact ([ordered]@{ Risk = 'An outage in the on-premises or hybrid chain can take a synchronized account down too.' }) -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix }
            return Complete-CAInvTest -Passed $false -Summary "No emergency account is synchronized, but $($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($review.Count -eq 1) { 'is' } else { 'are' }) disabled or not permanently Global Administrator." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $grouped = @($evidence | Where-Object { 'Through a group' -eq $_.PermanentGlobalAdmin })
        if ($grouped.Count -gt 0) {
            $names = Format-CAInvFixName @($grouped.User)
            $fix = Format-CAInvFix -Goal "make sure $names keeps Global Administrator when PIM fails." -Steps @(
                'Go to **ID Governance** > **Privileged Identity Management** > **Groups** and open the group that holds Global Administrator. Is it not listed there? Then its memberships are permanent.'
                "Is the membership of $names permanent and active? Then nothing is wrong. Otherwise assign the role to the account itself."
                'This check cannot read PIM for Groups, so it stays Investigate while the role comes through a group.'
            ) -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $grouped.Count 'emergency account') $(if ($grouped.Count -eq 1) { 'holds' } else { 'hold' }) Global Administrator through a group. With PIM that membership can be temporary." -Table $rows -Expected $expected -Evidence $raw -Fix $fix
        }
        if (@($evidence | Where-Object { 'Not known' -eq $_.PermanentGlobalAdmin }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Group members not read' -Summary 'A group that holds Global Administrator could not be read, so the assignment of every emergency account cannot be proven.' -Table $rows -Fact ([ordered]@{ 'Not read' = ($via.Unread -join ' ') }) -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'GroupMember.Read.All')
        }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account is cloud-only, enabled and permanently assigned Global Administrator.' -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'RoleManagement.Read.Directory') }
}
