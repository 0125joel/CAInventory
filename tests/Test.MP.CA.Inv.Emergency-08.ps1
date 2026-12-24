function Test-MpCAInvEmergency08 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-08',Title='Emergency access without dependency on PIM',Product='entra',Feature='privileged-identity-management',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag='Emergency',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole)
        $ga = @($roles | Where-Object {
            $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator'
        })
        $link = [ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' }
        $untyped = @($ga | Where-Object { -not $_.principalType })
        if ($untyped.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary "$(Format-CAInvCount $untyped.Count 'Global Administrator assignment') $(if ($untyped.Count -eq 1) { 'has' } else { 'have' }) no principal type, so permanent user assignments cannot be told apart." -Evidence ([pscustomobject]@{ GlobalAdminAssignments = $ga }) -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory', 'Directory.Read.All')
        }
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        # Without PIM there is no activation and no PIM page: the role is assigned under Roles & admins.
        $pimPage = 'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and select Global Administrator.'
        $pimSettings = 'Is a permanent active assignment not allowed? Change that first under **Settings** of the role.'
        $plainPage = 'Go to **Entra ID** > **Roles & admins**, open **Global Administrator**, select **Add assignments** and add'
        # A role held through a group counts for its members, and with PIM only a person can say whether that lasts.
        $via = $null
        $permanentIds = @(Get-CAInvPermanentGlobalAdminId -Roles $roles -UsersOnly -ViaGroup ([ref]$via))
        $expected = 'Every configured emergency account has a permanent (not PIM-eligible) Global Administrator assignment.'
        if ($permanentIds.Count -eq 0 -and $via.Unproven.Count -eq 0 -and $via.Unread.Count -eq 0) {
            $pim = Test-CAInvPimAvailable
            $steps = @(
                'No two emergency accounts yet? Set them up first and name them in `CAInventory.EmergencyAccountUpn` (`MP.CA.Inv.Emergency-01`).'
                if ($pim) { $pimPage; $pimSettings; 'Give each of them an **Active** assignment that is **Permanently assigned**.' }
                else { "$plainPage each of them." }
            )
            $fix = Format-CAInvFix -Goal 'give your emergency accounts a permanent Global Administrator assignment.' -Steps $steps -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No user has a permanent Global Administrator assignment, directly or through a group.' -Fact ([ordered]@{ 'Global Administrator assignments' = "$($ga.Count) found, none of them a permanent active assignment that reaches a user." }) -Expected $expected -Evidence ([pscustomobject]@{ GlobalAdminAssignments = $ga }) -Fix $fix
        }
        $emergency = @(Read-CAInvEmergencyAccount)
        if ($emergency.Count -eq 0) {
            $holderIds = @(@($permanentIds) + @($via.Unproven) | Select-Object -Unique)
            $names = if ($holderIds.Count -gt 0) { Resolve-CAInvName -Id $holderIds } else { @{} }
            $rows = @($holderIds | ForEach-Object { [pscustomobject]@{ Account = $names[$_]; Role = $(if ($_ -in $permanentIds) { 'Global Administrator (permanent)' } else { 'Global Administrator (through a group)' }) } })
            $held = if ($permanentIds.Count -gt 0) { "$(Format-CAInvCount $permanentIds.Count 'user') $(if ($permanentIds.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment. " } else { '' }
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$($held)No emergency accounts are configured." -Table $rows -Evidence ([pscustomobject]@{ PermanentAssignments = $permanent }) -Fix (Get-CAInvEmergencyNoneFix)
        }
        # Per account: proven, only through a group, not known because a group cannot be read, or proven without it.
        $status = @{}
        foreach ($account in $emergency) {
            $id = [string]$account.id
            $status[$id] = if ($id -in $permanentIds) { $true } elseif ($id -in $via.Unproven) { 'Through a group' } elseif ($via.Unread.Count -gt 0) { 'Not known' } else { $false }
        }
        $rows = @($emergency | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.userPrincipalName; 'Permanent Global Administrator' = $status[[string]$_.id] } })
        $raw = [pscustomobject]@{ Accounts = $emergency; PermanentAssignments = $permanent; PermanentIds = $permanentIds; ThroughGroup = $via.Unproven }
        $missing = @($emergency | Where-Object { $status[[string]$_.id] -is [bool] -and -not $status[[string]$_.id] })
        if ($missing.Count -gt 0) {
            $missingNames = @($missing | ForEach-Object userPrincipalName)
            $missingAffected = @($missing | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            $pim = Test-CAInvPimAvailable
            $who = Format-CAInvFixName $missingNames
            $steps = @(
                if ($pim) { $pimPage; $pimSettings; "Give $who an **Active** assignment that is **Permanently assigned**."; 'Then remove the eligible assignment, if there is one.' }
                else { "$plainPage $who." }
            )
            $fix = Format-CAInvFix -Goal "give $(Format-CAInvFixName $missingNames) a permanent Global Administrator assignment." -Steps $steps -Link $link
            $summary = if ($missing.Count -eq $emergency.Count) { "$(if ($emergency.Count -eq 1) { 'The only configured emergency account does not have' } else { "None of the $($emergency.Count) emergency accounts has" }) a permanent Global Administrator assignment." }
                else { "$($missing.Count) of $(Format-CAInvCount $emergency.Count 'emergency account') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no permanent Global Administrator assignment." }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects $missingAffected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $grouped = @($emergency | Where-Object { 'Through a group' -eq $status[[string]$_.id] })
        if ($grouped.Count -gt 0) {
            $names = Format-CAInvFixName @($grouped | ForEach-Object userPrincipalName)
            $fix = Format-CAInvFix -Goal "make sure $names keeps Global Administrator when PIM fails." -Steps @(
                'Go to **ID Governance** > **Privileged Identity Management** > **Groups** and open the group that holds Global Administrator. Is it not listed there? Then its memberships are permanent.'
                "Is the membership of $names permanent and active? Then nothing is wrong. Otherwise assign the role to the account itself."
                'This check cannot read PIM for Groups, so it stays Investigate while the role comes through a group.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $grouped.Count 'emergency account') $(if ($grouped.Count -eq 1) { 'holds' } else { 'hold' }) Global Administrator through a group. With PIM that membership can be temporary." -Table $rows -Expected $expected -Evidence $raw -Fix $fix
        }
        if (@($status.Values | Where-Object { 'Not known' -eq $_ }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Group members not read' -Summary "A group that holds Global Administrator could not be read, so the assignment of every emergency account cannot be proven." -Table $rows -Fact ([ordered]@{ 'Not read' = ($via.Unread -join ' ') }) -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'GroupMember.Read.All')
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $emergency.Count 'emergency account') $(if ($emergency.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment." -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent emergency access could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'RoleManagement.Read.Directory') }
}
