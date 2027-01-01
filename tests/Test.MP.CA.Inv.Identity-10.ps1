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
        if ($ids.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No policy that is on excludes a group.' -Evidence @(Get-CAInvPolicyEvidence @($policies | Where-Object { $_.state -eq 'enabled' })) -Fix 'Nothing to fix: no policy that is on excludes a group.' }
        $privileged = @(Read-CAInvIdentityRole -IncludeEligible)
        $unread = [System.Collections.Generic.List[string]]::new()
        $groupCache = @{}
        $roleCache = @{}
        # A role held through a role-assignable group belongs to the members of that group, so the group is replaced by them.
        $expanded = [System.Collections.Generic.List[object]]::new()
        $viaGroup = [System.Collections.Generic.List[object]]::new()
        # Learn: policies for users do not apply to service principals or to agents, so an exclusion changes nothing for them.
        $notPeople = '#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity', '#microsoft.graph.agentIdentityBlueprintPrincipal', '#microsoft.graph.agentUser'
        foreach ($role in $privileged) {
            if ([string]$role.principalType -in $notPeople) { continue }
            if ([string]$role.principalType -notlike '*group') { $expanded.Add($role); continue }
            try {
                $memberIds = @((Get-CAInvGroupMemberSet -GroupId ([string]$role.principalId)).Ids)
                $skip = @((Read-CAInvIdentityMembership -GroupIds ([string]$role.principalId) -WithType)[[string]$role.principalId] | Where-Object { $_.type -in $notPeople } | ForEach-Object id)
                foreach ($memberId in @($memberIds | Where-Object { $_ -notin $skip })) {
                    $row = [pscustomobject]@{ principalId = [string]$memberId; principalType = ''; principalName = ''; roleName = $role.roleName; roleTemplate = $role.roleTemplate; directoryScopeId = $role.directoryScopeId; assignmentType = $role.assignmentType; endDateTime = $role.endDateTime }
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
            return Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from policies that are on no longer exist, so there are no members to judge." -Table $deletedRows -Evidence ([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $excluding) }) -Fix 'Nothing to fix here: there is no member to judge. `MP.CA.Inv.Foundation-05` reports the deleted groups.'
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
        function Get-AccountLabel($Row) { if ($Row.PrincipalName) { [string]$Row.PrincipalName } else { [string]$Row.Principal } }
        function Get-ExposedRows($Items) {
            @($Items | Sort-Object Role | ForEach-Object {
                [pscustomobject]@{
                    Account    = Get-AccountLabel $_
                    Role       = $_.Role
                    Assignment = $(if ($_.Assignment -eq 'Assigned' -and -not $_.Ends) { 'Permanent' } elseif ($_.Assignment -eq 'Assigned') { 'Active until a set date' } else { [string]$_.Assignment })
                    'Member of excluded group' = Get-GroupLabel $_.ExclusionGroup
                }
            })
        }
        if ($exposed.Count -gt 0) {
            $accountCount = @($exposed | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
            $exposedGroups = @($exposed | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
            $maybe = @($exposed | Where-Object { [string]$_.Principal -in $candidates } | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
            # E10: the narrow scope of a policy that a normal sign-in never meets: only an authentication context, a user action, target None, or only legacy clients ('' is a normal sign-in).
            function Get-NarrowKind($Policy) {
                $targetKind = (Get-CAInvPolicyTarget -Policy $Policy).Kind
                if ($targetKind -in 'Action', 'Context', 'None') { return $targetKind }
                $clientTypes = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
                if ($clientTypes.Count -gt 0 -and @($clientTypes | Where-Object { $_ -notin 'exchangeActiveSync', 'other' }).Count -eq 0) { return 'Legacy' }
                return ''
            }
            # Own policy: enabled, with a grant, and reaching people by user, group or role rather than All users or guest types.
            $candidatePolicies = @(foreach ($policy in $policies) {
                if ($policy.state -ne 'enabled') { continue }
                if (@(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @()).Count -eq 0 -and $null -eq (Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength' -Default $null)) { continue }
                $scope = ConvertTo-CAInvUserScope -Policy $policy -Groups $groupCache -Roles $roleCache
                if ($scope.IncludeAll -or $scope.IncludeAllGuests -or $scope.IncludeTypes.Count -gt 0) { continue }
                [pscustomobject]@{ Id = [string]$policy.id; Name = $scope.Name; Scope = $scope; Narrow = Get-NarrowKind $policy }
            })
            $judgement = @{}
            $unknownReasons = [System.Collections.Generic.List[string]]::new()
            foreach ($account in @($exposed | ForEach-Object { [string]$_.Principal } | Select-Object -Unique)) {
                $accountGroups = @($exposed | Where-Object { [string]$_.Principal -eq $account } | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
                $leaving = @($excluding | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { [string]$_ -in $accountGroups }).Count -gt 0 })
                $leavingIds = @($leaving | ForEach-Object { [string]$_.id })
                $leavingNarrow = @($leaving | ForEach-Object { Get-NarrowKind $_ })
                $blocks = $leaving.Count -gt 0 -and @($leaving | Where-Object { 'block' -notin @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @()) }).Count -eq 0
                # The account counts as holding a role it is eligible for on the whole tenant, as its role table is copied, never the cached Set.
                $view = @{}
                $accountRoles = @($expanded | Where-Object { [string]$_.principalId -eq $account -and [string]$_.directoryScopeId -in '', '/' -and $_.roleTemplate })
                foreach ($row in $accountRoles) {
                    $roleId = [string]$row.roleTemplate
                    if (-not $roleCache.ContainsKey($roleId)) { $roleCache[$roleId] = Get-CAInvPolicyRoleHolder -RoleId $roleId }
                }
                foreach ($key in $roleCache.Keys) { $view[$key] = $roleCache[$key] }
                foreach ($row in $accountRoles) {
                    $roleId = [string]$row.roleTemplate
                    $info = $roleCache[$roleId]
                    if ($null -eq $info -or $info.Error -or $info['Doubt'] -or $null -eq $info.Set) { continue }
                    if ((Get-CAInvPolicyRoleKind -RoleId $roleId) -ne 'BuiltIn') { continue }
                    $set = [System.Collections.Generic.HashSet[string]]::new([string[]]@($info.Set), [System.StringComparer]::OrdinalIgnoreCase)
                    [void]$set.Add($account)
                    $view[$roleId] = @{ Set = $set; Error = ''; Doubt = $false }
                }
                $own = ''
                $unknown = [System.Collections.Generic.List[string]]::new()
                foreach ($candidate in $candidatePolicies) {
                    if ($candidate.Id -in $leavingIds) { continue }
                    # E10: a policy that a normal sign-in never meets is no own policy, unless every policy that leaves the account out has that same narrow scope.
                    if ($candidate.Narrow -and @($leavingNarrow | Where-Object { $_ -ne $candidate.Narrow }).Count -gt 0) { continue }
                    $result = Test-CAInvUserInScope -Scope $candidate.Scope -UserId $account -Groups $groupCache -Roles $view
                    if ($result.State -eq 'Covered') { $own = $candidate.Name; break }
                    if ($result.State -eq 'Unknown') {
                        $reason = switch ($result.Via) { 'group' { [string]$groupCache[$result.Id].Error } 'role' { [string]$roleCache[$result.Id].Error } default { '' } }
                        if (-not $reason) { $reason = "Policy $($candidate.Name) could not be fully read." }
                        if ($reason -notin $unknown) { $unknown.Add($reason) }
                    }
                }
                $kind = if ($own) { 'Own' } elseif ($blocks) { 'Block' } elseif ($unknown.Count -gt 0) { 'Unknown' } else { 'Fail' }
                if ($kind -eq 'Unknown') { foreach ($reason in $unknown) { if ($reason -notin $unknownReasons) { $unknownReasons.Add($reason) } } }
                $judgement[$account] = [pscustomobject]@{ Kind = $kind; Own = $own; Left = @($leaving | ForEach-Object { [string]$_.displayName }) }
            }
            foreach ($reason in $unknownReasons) { if ($reason -notin $unread) { $unread.Add($reason) } }
            $failing = @($exposed | Where-Object { $judgement[[string]$_.Principal].Kind -eq 'Fail' -and [string]$_.Principal -notin $candidates })
            $maybeFail = @($exposed | Where-Object { $judgement[[string]$_.Principal].Kind -eq 'Fail' -and [string]$_.Principal -in $candidates })
            $judged = @($exposed | Where-Object { $judgement[[string]$_.Principal].Kind -in 'Own', 'Block' })
            if ($failing.Count -gt 0) {
                $failRows = Get-ExposedRows $failing
                $failGroups = @($failing | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
                $failAccounts = @($failing | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
                $affected = @($failing | Sort-Object Principal -Unique | ForEach-Object { [pscustomobject]@{ id = $_.Principal; displayName = Get-AccountLabel $_ } })
                $toJudge = @($judged | Sort-Object Principal -Unique | ForEach-Object {
                    $j = $judgement[[string]$_.Principal]
                    "$(Get-AccountLabel $_) $(if ($j.Own) { "has own policy $($j.Own)" } else { "is left out of $($j.Left -join ', ')" })"
                })
                if ($toJudge.Count -gt 0) { $facts['To judge'] = "$($toJudge -join '; ')." }
                # Not counted, because one of them may be an emergency account. The raw data alone would hide it.
                $possible = @($maybeFail | Group-Object { [string]$_.Principal } | ForEach-Object {
                    "$(Get-AccountLabel $_.Group[0]) ($(@($_.Group | ForEach-Object { Get-GroupLabel $_.ExclusionGroup } | Select-Object -Unique) -join ', '))"
                })
                if ($possible.Count -gt 0) { $facts['Possible emergency accounts'] = "$(Format-CAInvCount $possible.Count 'permanent Global Administrator') in an excluded group $(if ($possible.Count -eq 1) { 'is' } else { 'are' }) not counted: $($possible -join '; ')." }
                $summary = "$(Format-CAInvCount $failAccounts 'account') with an admin role (active or eligible) $(if ($failAccounts -eq 1) { 'is' } else { 'are' }) in $(Format-CAInvCount $failGroups.Count 'group') excluded from policies that are on."
                $policyRows = @(Get-PolicyRows $failGroups)
                $who = @($failRows | ForEach-Object Account)
                # Nobody can meet a block (Learn): without the exclusion the administrators are shut out, so only the other policies get a step.
                $involved = @($excluding | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { [string]$_ -in $failGroups }).Count -gt 0 })
                $blocking = @($involved | Where-Object { 'block' -in @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @()) })
                $asking = @($involved | Where-Object { $_ -notin $blocking })
                $askingGroups = @($asking | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @() } | ForEach-Object { [string]$_ })
                $otherGroups = @($failGroups | Where-Object { $_ -in $askingGroups })
                # Whoever does not need to get in leaves the exclusion of the block. Taking an account out of a group with its own policy would end that policy too.
                $blockGroups = @($failGroups | Where-Object { $_ -notin $askingGroups })
                $blockOwn = @($blockGroups | Where-Object { $id = $_; @($policies | Where-Object { $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeGroups' -Default @()) -contains $id }).Count -gt 0 }).Count -gt 0
                # E01: a group that also holds others, such as an emergency account, keeps them out of the block.
                $failIds = @($failing | ForEach-Object { [string]$_.Principal })
                $blockOthers = @($blockGroups | Where-Object { @($memberSets[[string]$_] | Where-Object { [string]$_ -notin $failIds }).Count -gt 0 }).Count -gt 0
                $leave = if ($blockGroups.Count -eq 0) { '' } elseif ($blockOwn -and $blockOthers) { " If not, the group also holds other accounts: first exclude its other members from $(Format-CAInvFixName @($blocking | ForEach-Object displayName)) with a group of their own, and then remove the group there under **Users** > **Exclude**." } elseif ($blockOwn) { " If not, open $(Format-CAInvFixName @($blocking | ForEach-Object displayName)) and remove the group under **Users** > **Exclude**." } else { " If not, open the group $(Format-CAInvFixName @($blockGroups | ForEach-Object { Get-GroupLabel $_ })) and remove the accounts in the table." }
                $these = if ($blocking.Count -gt 0) { Format-CAInvFixName @($asking | ForEach-Object displayName) } else { 'the policies in the table' }
                $steps = @(
                    if ($blocking.Count -gt 0) { "$(Format-CAInvFixName @($blocking | ForEach-Object displayName)) $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }): without the exclusion these administrators are shut out there. Do they need to get in? Exclude them $(if ($asking.Count -gt 0) { 'there ' })with a group that no other policy excludes.$leave" }
                    if ($asking.Count -gt 0) { "Check that $(Format-CAInvFixName $who) can meet $these, for example with a passkey or a managed device." }
                    if ($otherGroups.Count -gt 0) { "Go to **Entra ID** > **Groups** > **All groups**, open $(Format-CAInvFixName @($otherGroups | ForEach-Object { Get-GroupLabel $_ })) and remove the accounts in the table, also when the membership comes through a nested group." }
                    if ($otherGroups.Count -gt 0) { 'Does someone need the exclusion for normal work? Give them a separate account for administration that is not in the group.' }
                    'Run the test again.'
                )
                $watch = @(
                    if ($asking.Count -gt 0) { 'An account that is no longer excluded gets the policies at once. Without a method that fits, it is locked out.' }
                    if ($maybe -gt 0) { "$(Format-CAInvCount $maybe 'permanent Global Administrator') outside the table may be $(if ($maybe -eq 1) { 'an emergency account' } else { 'emergency accounts' }): set ``CAInventory.EmergencyAccountUpn`` before you change anything." }
                )
                $fix = Format-CAInvFix -Goal $(if ($asking.Count -eq 0) { 'decide whether these administrators need the exclusion from a policy that blocks.' } elseif ($otherGroups.Count -gt 0) { 'take the administrators out of the excluded groups.' } else { 'let the policies in the table apply to the administrators too.' }) -Steps $steps -WatchOut $watch -Link $link
                return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $failRows -Fact $facts -MaxRows 40 -Expected 'Only emergency accounts and Directory Synchronization Accounts with an admin role are in a group that a policy excludes.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $exposed -Fix $fix
            }
            $rows = Get-ExposedRows $exposed
            $policyRows = @(Get-PolicyRows $exposedGroups)
            if ($unread.Count -gt 0) {
                # The conclusion gives the reason already, so the fact only keeps the count.
                $facts['Not read'] = if ($unread.Count -gt 1) { "$($unread.Count) groups could not be read." }
                return Complete-CAInvTest -Investigate -Undecided -Summary "Privileged exclusion cross-check incomplete: $($unread[0])" -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $exposed -Fix (Get-CAInvReadFix -Permission $permission)
            }
            # Without configured emergency accounts, a possible emergency account cannot be told apart from a wrong exclusion.
            if ($emergency.Count -eq 0 -and ($maybeFail.Count -gt 0 -or @($exposed | Where-Object { [string]$_.Principal -notin $candidates }).Count -eq 0)) {
                $summaryAll = "$(Format-CAInvCount $accountCount 'account') with an admin role (active or eligible) $(if ($accountCount -eq 1) { 'is' } else { 'are' }) in $(Format-CAInvCount $exposedGroups.Count 'group') excluded from policies that are on."
                $fix = Get-CAInvSettingFix -Name 'CAInventory.EmergencyAccountUpn' -Example '["breakglass1@contoso.onmicrosoft.com"]' -Goal 'tell the check which accounts are your emergency accounts.'
                return Complete-CAInvTest -Investigate -Undecided -Summary "$summaryAll No emergency accounts are configured, so it cannot be told whether $(if ($accountCount -eq 1) { 'it belongs' } else { 'they belong' }) there." -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $exposed -Fix $fix
            }
            $judgedAccounts = @($judged | ForEach-Object { [string]$_.Principal } | Select-Object -Unique)
            $judgedGroups = @($judged | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
            $ownJudged = @($judgedAccounts | Where-Object { $judgement[$_].Kind -eq 'Own' })
            $blockJudged = @($judgedAccounts | Where-Object { $judgement[$_].Kind -eq 'Block' })
            $judgedRows = @($judged | Sort-Object Role | ForEach-Object {
                $j = $judgement[[string]$_.Principal]
                [pscustomobject]@{ Account = Get-AccountLabel $_; Role = $_.Role; 'Left out of' = @($j.Left) -join ', '; 'Own policy' = $(if ($j.Own) { $j.Own } else { 'None, the policy blocks' }) }
            })
            $leftNames = @($judgedAccounts | ForEach-Object { $judgement[$_].Left } | Select-Object -Unique)
            $ownNames = @($ownJudged | ForEach-Object { $judgement[$_].Own } | Select-Object -Unique)
            $ownLeft = @($ownJudged | ForEach-Object { $judgement[$_].Left } | Select-Object -Unique)
            $blockNames = @($blockJudged | ForEach-Object { $judgement[$_].Left } | Select-Object -Unique)
            $ownGroupIds = @($judged | Where-Object { $judgement[[string]$_.Principal].Kind -eq 'Own' } | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
            $blockGroupIds = @($judged | Where-Object { $judgement[[string]$_.Principal].Kind -eq 'Block' } | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique)
            $leftText = if ($leftNames.Count -le 2) { $leftNames -join ' and ' } else { Format-CAInvCount $leftNames.Count 'policy' }
            $summary = "$(Format-CAInvCount $judgedAccounts.Count 'account') with an admin role $(if ($judgedAccounts.Count -eq 1) { 'is' } else { 'are' }) left out of $leftText. A person must decide whether that exclusion is right."
            # F102: a group with its own policy keeps its members. Removing the group would also drop the accounts that are not in the table.
            $ownGroupsWithOthers = @($ownGroupIds | Where-Object { $gid = [string]$_; @($memberSets[$gid] | Where-Object { [string]$_ -notin $judgedAccounts }).Count -gt 0 })
            # E01: the same rule for a group under a block. Emergency accounts in the group are members that are not judged, so the group keeps its exclusion.
            $blockGroupsWithOthers = @($blockGroupIds | Where-Object { $gid = [string]$_; @($memberSets[$gid] | Where-Object { [string]$_ -notin $judgedAccounts }).Count -gt 0 })
            # Taking an account out of a group that another policy includes would end that policy for it too.
            # The same for the group of an administrator with a policy of their own: that policy often includes the group.
            $ownInOther = @($ownGroupsWithOthers | Where-Object { $gid = [string]$_; @($policies | Where-Object { $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeGroups' -Default @()) -contains $gid }).Count -gt 0 }).Count -gt 0
            $blockInOther = @($blockGroupsWithOthers | Where-Object { $gid = $_; @($policies | Where-Object { $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeGroups' -Default @()) -contains $gid }).Count -gt 0 }).Count -gt 0
            $steps = @(
                if ($ownJudged.Count -gt 0) { "Compare $(Format-CAInvFixName $ownNames) with $(Format-CAInvFixName $ownLeft) under Target resources, Conditions and Grant. Whatever $(Format-CAInvFixName $ownNames) lacks, add it there. When the exclusion is not needed, $(if ($ownInOther) { "first exclude the other members of $(Format-CAInvFixName @($ownGroupsWithOthers | ForEach-Object { Get-GroupLabel $_ })) from $(Format-CAInvFixName $ownLeft) with a group of their own, and then remove the group there under **Users** > **Exclude**. The accounts stay in the group, because another policy includes it." } elseif ($ownGroupsWithOthers.Count -gt 0) { "take the accounts in the table out of $(Format-CAInvFixName @($ownGroupsWithOthers | ForEach-Object { Get-GroupLabel $_ })), because the group also holds accounts that are not in the table." } else { "remove $(if ($ownGroupIds.Count -eq 1) { 'the group' } else { 'the groups' }) $(Format-CAInvFixName @($ownGroupIds | ForEach-Object { Get-GroupLabel $_ })) under **Users** > **Exclude** in $(Format-CAInvFixName $ownLeft)." })" }
                if ($blockJudged.Count -gt 0) { "Decide whether these accounts must get past $(Format-CAInvFixName $blockNames). If not, $(if ($blockInOther) { "first exclude the other members of $(Format-CAInvFixName @($blockGroupIds | ForEach-Object { Get-GroupLabel $_ })) from $(Format-CAInvFixName $blockNames) with a group of their own, and then remove the group there under **Users** > **Exclude**. The accounts stay in the group, because another policy includes it." } elseif ($blockGroupsWithOthers.Count -gt 0) { "take the accounts in the table out of $(Format-CAInvFixName @($blockGroupIds | ForEach-Object { Get-GroupLabel $_ })). Leave the exclusion in $(Format-CAInvFixName $blockNames) in place, because it also covers accounts that are not in the table." } else { "take the group $(Format-CAInvFixName @($blockGroupIds | ForEach-Object { Get-GroupLabel $_ })) out of the exclusion under **Users** > **Exclude** in $(Format-CAInvFixName $blockNames)." })" }
                'Run the test again.'
            )
            $watch = @(
                if ($blockJudged.Count -gt 0) { "Without the exclusion $(Format-CAInvFixName $blockNames) $(if ($blockNames.Count -eq 1) { 'blocks' } else { 'block' }) these accounts, and nobody can meet a block. Check first whether someone needs this access. Emergency accounts stay excluded." }
                if ($maybe -gt 0) { "$maybe of these $(if ($maybe -eq 1) { 'is a permanent Global Administrator and may be an emergency account' } else { 'are permanent Global Administrators and may be emergency accounts' }): set ``CAInventory.EmergencyAccountUpn`` before you change anything." }
            )
            $fix = Format-CAInvFix -Goal 'decide whether the exclusion is right.' -Steps $steps -WatchOut $watch -Link $link
            $affected = @($judged | Sort-Object Principal -Unique | ForEach-Object { [pscustomobject]@{ id = $_.Principal; displayName = Get-AccountLabel $_ } })
            return Complete-CAInvTest -Investigate -Summary $summary -PolicyTable (Get-PolicyRows $judgedGroups) -Table $judgedRows -Fact $facts -MaxRows 40 -Expected 'Only emergency accounts and Directory Synchronization Accounts with an admin role are in a group that a policy excludes.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $exposed -Fix $fix
        }
        $checked = @($memberSets.Keys)
        $rows = @(@($checked | ForEach-Object { [pscustomobject]@{ Group = Get-GroupLabel $_; Status = if (@($found | Where-Object ExclusionGroup -eq $_).Count -gt 0) { 'Only allowed admin accounts' } else { 'No admin role holders' } } } | Sort-Object Group) + $deletedRows)
        $evidence = [pscustomobject]@{ excludedGroupIds = $checked; adminRoleMembers = $found; policies = @(Get-CAInvPolicyEvidence $excluding) }
        if ($unread.Count -gt 0) {
            $facts['Not read'] = if ($unread.Count -gt 1) { "$($unread.Count) groups could not be read." }
            return Complete-CAInvTest -Investigate -Undecided -Summary "Privileged exclusion cross-check incomplete: $($unread[0])" -PolicyTable @(Get-PolicyRows $checked) -Table $rows -Fact $facts -Evidence $evidence -Fix (Get-CAInvReadFix -Permission $permission)
        }
        Complete-CAInvTest -Passed $true -Summary "No account with an admin role is in the $(Format-CAInvCount $checked.Count 'group') excluded from policies that are on$(if ($allowed -gt 0) { ', other than accounts that belong there' })." -PolicyTable @(Get-PolicyRows $checked) -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged exclusion cross-check incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
