function Test-MpCAInvIdentity10 {
    [MaesterTest(Id='MP.CA.Inv.Identity-10',Title='No administrator in a CA exclusion group',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    $link = [ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' }
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $ids = @(@(foreach ($policy in $policies) {
            if ($policy.state -eq 'enabled') { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() }
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($ids.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No policy that is on excludes a group.' -Evidence @(Get-CAInvPolicyEvidence @($policies | Where-Object { $_.state -eq 'enabled' })) -Fix 'Nothing to fix: no policy that is on excludes a group.' }
        $privileged = @(Read-CAInvIdentityRole -IncludeEligible)
        $unread = [System.Collections.Generic.List[string]]::new()
        # A role held through a role-assignable group belongs to the members of that group, so the group is replaced by them.
        $expanded = [System.Collections.Generic.List[object]]::new()
        $viaGroup = [System.Collections.Generic.List[object]]::new()
        foreach ($role in $privileged) {
            if ([string]$role.principalType -notlike '*group') { $expanded.Add($role); continue }
            try {
                foreach ($memberId in @((Get-CAInvGroupMemberSet -GroupId ([string]$role.principalId)).Ids)) {
                    $row = [pscustomobject]@{ principalId = [string]$memberId; principalType = ''; principalName = ''; roleName = $role.roleName; roleTemplate = $role.roleTemplate; assignmentType = $role.assignmentType; endDateTime = $role.endDateTime }
                    $expanded.Add($row)
                    $viaGroup.Add($row)
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        }
        $memberNames = if ($viaGroup.Count -gt 0) { Resolve-CAInvName -Id @($viaGroup | ForEach-Object { [string]$_.principalId }) -Max 50 } else { @{} }
        foreach ($row in $viaGroup) { $row.principalName = [string]$memberNames[[string]$row.principalId] }
        # Emergency accounts and the directory synchronization account belong outside these policies.
        $emergency = @(Read-CAInvEmergencyAccount | ForEach-Object { [string]$_.id })
        $sync = @($expanded | Where-Object { $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' } | ForEach-Object { [string]$_.principalId })
        $candidates = if ($emergency.Count -eq 0) {
            @(Get-CAInvPermanentGlobalAdminId -Roles $privileged -UsersOnly) +
                @($viaGroup | Where-Object { $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime } | ForEach-Object { [string]$_.principalId })
        } else { @() }
        $missing = [System.Collections.Generic.List[string]]::new()
        $memberSets = [ordered]@{}
        foreach ($id in $ids) {
            try {
                $group = Get-CAInvGroupMemberSet -GroupId ([string]$id)
                if ($group.Gone) { $missing.Add([string]$id) } else { $memberSets[[string]$id] = $group.Ids }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        }
        $names = @{}
        if ($missing.Count -gt 0) { $names = Resolve-CAInvName -Id @($missing) -Max 50 }
        $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Status = 'Group no longer exists' } })
        $facts = [ordered]@{}
        if ($missing.Count -gt 0) { $facts['Deleted groups'] = "$(Format-CAInvCount $missing.Count 'excluded group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." }
        $excluding = @($policies | Where-Object { $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @()).Count -gt 0 })
        if ($missing.Count -eq $ids.Count) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from policies that are on no longer exist, so there are no members to judge." -Table $deletedRows -Evidence ([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $excluding) }) -Fix 'Nothing to fix here: there is no member to judge. `MP.CA.Inv.Foundation-05` reports the deleted groups.'
        }
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $found = @(foreach ($id in @($memberSets.Keys)) {
            $memberSet = $memberSets[$id]
            if ($memberSet.Count -eq 0) { continue }
            foreach ($role in $expanded) {
                if ($null -eq $role.principalId -or -not $memberSet.Contains([string]$role.principalId)) { continue }
                $held = if ($role.assignmentType -eq 'Assigned' -and -not $role.endDateTime) { 'Permanent' } else { "$($role.assignmentType)$(if ($role.endDateTime) { ' until a set date' })" }
                if (-not $seen.Add("$($role.principalId)|$($role.roleTemplate)|$held|$id")) { continue }
                [pscustomobject]@{ ExclusionGroup=$id; Principal=$role.principalId; PrincipalName=$role.principalName; Role=$role.roleName; Assignment=$role.assignmentType; Ends=$role.endDateTime }
            }
        })
        $exposed = @($found | Where-Object { [string]$_.Principal -notin $emergency -and [string]$_.Principal -notin $sync })
        $allowed = @($found | Where-Object { $_ -notin $exposed } | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
        if ($allowed -gt 0) { $facts['Allowed'] = "$(Format-CAInvCount $allowed 'excluded account') $(if ($allowed -eq 1) { 'is' } else { 'are' }) allowed: emergency accounts or Directory Synchronization Accounts." }
        if ($unread.Count -gt 0) { $facts['Not read'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'group').Trim() }
        $groupNames = Resolve-CAInvName -Id @($ids | Where-Object { $_ -notin $missing }) -Max 50
        function Get-GroupLabel($Id) { ([string]$groupNames[[string]$Id]) -replace ' \(deleted\)$', '' }
        function Get-PolicyRows($GroupIds) {
            foreach ($policy in $excluding) {
                $hit = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { [string]$_ -in $GroupIds })
                if ($hit.Count -eq 0) { continue }
                $row = Get-CAInvPolicyRow -Policy $policy
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Excludes group' = @($hit | ForEach-Object { Get-GroupLabel $_ }) -join ', ' }
            }
        }
        if ($exposed.Count -gt 0) {
            $rows = @($exposed | Sort-Object Role | ForEach-Object {
                [pscustomobject]@{
                    Account    = $(if ($_.PrincipalName) { $_.PrincipalName } else { $_.Principal })
                    Role       = $_.Role
                    Assignment = $(if ($_.Assignment -eq 'Assigned' -and -not $_.Ends) { 'Permanent' } elseif ($_.Assignment -eq 'Assigned') { 'Active until a set date' } else { [string]$_.Assignment })
                    'Member of excluded group' = Get-GroupLabel $_.ExclusionGroup
                }
            })
            $accountCount = @($exposed | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
            $exposedGroups = @($exposed | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
            $affected = @($exposed | Sort-Object Principal -Unique | ForEach-Object { [pscustomobject]@{ id = $_.Principal; displayName = $(if ($_.PrincipalName) { $_.PrincipalName } else { $_.Principal }) } })
            $policyRows = @(Get-PolicyRows $exposedGroups)
            $summary = "$(Format-CAInvCount $accountCount 'account') with an admin role (active or eligible) $(if ($accountCount -eq 1) { 'is' } else { 'are' }) in $(Format-CAInvCount $exposedGroups.Count 'group') excluded from policies that are on."
            # An account that nobody named can only be an emergency account when it is a permanent Global Administrator.
            if (@($exposed | Where-Object { [string]$_.Principal -notin $candidates }).Count -gt 0) {
                $maybe = @($exposed | Where-Object { [string]$_.Principal -in $candidates } | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
                $who = @($rows | ForEach-Object Account)
                $steps = @(
                    "Check first that $(Format-CAInvFixName $who) can meet the policies in the table, for example with a passkey or a managed device."
                    "Go to **Entra ID** > **Groups** > **All groups**, open $(Format-CAInvFixName @($exposedGroups | ForEach-Object { Get-GroupLabel $_ })) and remove the accounts in the table, also when the membership comes through a nested group."
                    'Does someone need the exclusion for normal work? Give them a separate account for administration that is not in the group.'
                    'Run the test again.'
                )
                $watch = @(
                    'An account that leaves the group gets the policies at once. Without a method that fits, it is locked out.'
                    if ($maybe -gt 0) { "$maybe of these $(if ($maybe -eq 1) { 'is a permanent Global Administrator and may be an emergency account' } else { 'are permanent Global Administrators and may be emergency accounts' }): set ``CAInventory.EmergencyAccountUpn`` before you remove them." }
                )
                $fix = Format-CAInvFix -Goal 'take the administrators out of the excluded groups.' -Steps $steps -WatchOut $watch -Link $link
                return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $rows -Fact $facts -MaxRows 40 -Expected 'Only emergency accounts and Directory Synchronization Accounts with an admin role are in a group that a policy excludes.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $exposed -Fix $fix
            }
            if ($unread.Count -gt 0) {
                # The conclusion gives the reason already, so the fact only keeps the count.
                $facts['Not read'] = if ($unread.Count -gt 1) { "$($unread.Count) groups could not be read." }
                return Complete-CAInvTest -Skipped -Summary "Privileged exclusion cross-check incomplete: $($unread[0])" -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $exposed -Fix (Get-CAInvReadFix -Permission $permission)
            }
            $fix = Get-CAInvSettingFix -Name 'CAInventory.EmergencyAccountUpn' -Example '["breakglass1@contoso.onmicrosoft.com"]' -Goal 'tell the check which accounts are your emergency accounts.'
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$summary No emergency accounts are configured, so it cannot be told whether $(if ($accountCount -eq 1) { 'it belongs' } else { 'they belong' }) there." -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $exposed -Fix $fix
        }
        $checked = @($memberSets.Keys)
        $rows = @(@($checked | ForEach-Object { [pscustomobject]@{ Group = Get-GroupLabel $_; Status = if (@($found | Where-Object ExclusionGroup -eq $_).Count -gt 0) { 'Only allowed admin accounts' } else { 'No admin role holders' } } } | Sort-Object Group) + $deletedRows)
        $evidence = [pscustomobject]@{ excludedGroupIds = $checked; adminRoleMembers = $found; policies = @(Get-CAInvPolicyEvidence $excluding) }
        if ($unread.Count -gt 0) {
            $facts['Not read'] = if ($unread.Count -gt 1) { "$($unread.Count) groups could not be read." }
            return Complete-CAInvTest -Skipped -Summary "Privileged exclusion cross-check incomplete: $($unread[0])" -PolicyTable @(Get-PolicyRows $checked) -Table $rows -Fact $facts -Evidence $evidence -Fix (Get-CAInvReadFix -Permission $permission)
        }
        Complete-CAInvTest -Passed $true -Summary "No account with an admin role is in the $(Format-CAInvCount $checked.Count 'group') excluded from policies that are on$(if ($allowed -gt 0) { ', other than accounts that belong there' })." -PolicyTable @(Get-PolicyRows $checked) -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged exclusion cross-check incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
