function Test-MpCAInvIdentity30 {
    [MaesterTest(Id='MP.CA.Inv.Identity-30',Title='Privileged roles are held by cloud-only accounts',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    try {
        # The privileged label exists only in beta (Learn, privileged roles and permissions).
        $privileged = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions' -ApiVersion beta -Filter 'isPrivileged eq true')
        if ($privileged.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'Graph returned no role with the privileged label. Global Administrator always has it, so the read is incomplete.' -Evidence @([pscustomobject]@{ privilegedRoles = @() }) -Fix (Get-CAInvReadFix -Permission $permission) }
        $privilegedIds = @($privileged | ForEach-Object { [string]$_.id; [string]$_.templateId } | Where-Object { $_ } | Select-Object -Unique)

        # As in Identity-25: the PIM schedules with Entra ID P2 or Governance, and the plain role assignments without it.
        # A read that fails never hides a synchronized account that another read proves, so its reason is kept until the verdict.
        $partErrors = [System.Collections.Generic.List[string]]::new()
        $pim = $true
        try { $license = Get-CAInvLicense; $pim = $license.EntraIdP2 -or $license.EntraIdGovernance }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $partErrors.Add([string]$_.Exception.Message)
        }
        $readErrors = $null
        $assignments = @(if ($pim) { Read-CAInvIdentityRole -IncludeEligible -ReadErrors ([ref]$readErrors) } else { Read-CAInvIdentityRole -WithoutPim })
        foreach ($readError in @($readErrors | Where-Object { $_ })) { $partErrors.Add($readError) }
        if ($assignments.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'No role assignment was read. A tenant always has a Global Administrator, so the read is incomplete.' -Evidence @([pscustomobject]@{ privilegedRoles = @($privileged); assignments = @() }) -Fix (Get-CAInvReadFix -Permission $permission) }
        # A role that could not be read can be privileged. It only matters when a user or a group holds it; a service principal, device or agent does not.
        foreach ($roleError in @($assignments | Where-Object { (Get-CAInvProperty -InputObject $_ -Path 'roleError' -Default '') -and $_.principalType -notin '#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity', '#microsoft.graph.agentIdentityBlueprintPrincipal', '#microsoft.graph.agentUser' } | ForEach-Object roleError | Select-Object -Unique)) { $partErrors.Add($roleError) }

        # Only the privileged roles decide. The other roles are read only for the fact about direct users.
        $privilegedAssignments = [System.Collections.Generic.List[object]]::new()
        $otherAssignments = [System.Collections.Generic.List[object]]::new()
        foreach ($assignment in $assignments) {
            if ($assignment.roleDefinitionId -in $privilegedIds -or $assignment.roleTemplate -in $privilegedIds -or (Get-CAInvProperty -InputObject $assignment -Path 'isPrivileged' -Default $false) -eq $true) { $privilegedAssignments.Add($assignment) }
            else { $otherAssignments.Add($assignment) }
        }

        $users = @{}
        foreach ($user in @(Read-CAInvDirectoryUser)) { if ($user.id) { $users[[string]$user.id] = $user } }

        $unread = [System.Collections.Generic.List[string]]::new()
        $unresolved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $found = [System.Collections.Generic.List[object]]::new()
        $holderUsers = [System.Collections.Generic.List[object]]::new()
        $groups = @{}
        foreach ($assignment in $privilegedAssignments) {
            $through = 'Direct'
            $members = @([pscustomobject]@{ id = [string]$assignment.principalId; type = [string]$assignment.principalType })
            if ([string]$assignment.principalType -eq '#microsoft.graph.group') {
                $groupId = [string]$assignment.principalId
                $through = "Group $(if ($assignment.principalName) { $assignment.principalName } else { $groupId })"
                if (-not $groups.ContainsKey($groupId)) {
                    # A deleted group has no members. A group that cannot be read never hides a synchronized account found elsewhere.
                    $groups[$groupId] = try { @((Read-CAInvIdentityMembership -GroupIds @($groupId) -WithType)[$groupId]) }
                        catch {
                            if (-not (Test-CAInvReadError $_)) { throw }
                            $unread.Add([string]$_.Exception.Message)
                            @()
                        }
                }
                $members = @($groups[$groupId])
            }
            foreach ($member in $members) {
                if (-not $member -or -not $member.id) { continue }
                $user = $users[[string]$member.id]
                if (-not $user) {
                    # Service principals, devices and agents are no persons. A user, or a type Graph does not return, stays unknown.
                    if (-not $member.type -or $member.type -eq '#microsoft.graph.user') { [void]$unresolved.Add([string]$member.id) }
                    continue
                }
                $holderUsers.Add($user)
                # Graph gives null for an account that was never synchronized, so only true counts as synchronized.
                if ($user.onPremisesSyncEnabled -ne $true) { continue }
                $found.Add([pscustomobject]@{
                    Id = [string]$user.id
                    Name = [string]$user.userPrincipalName
                    User = $user
                    Row = [pscustomobject]@{
                        User = [string]$user.userPrincipalName
                        Role = [string]$assignment.roleName
                        Assignment = $(if ($assignment.assignmentType -eq 'Eligible') { 'Eligible' } elseif ($assignment.assignmentType -eq 'Assigned' -and -not $assignment.endDateTime) { 'Permanent' } else { 'Active time-bound' })
                        Through = $through
                        Enabled = $(if ([bool]$user.accountEnabled) { 'Yes' } else { 'No' })
                    }
                })
            }
        }

        $synced = @($found | Sort-Object Id -Unique)
        $holderIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($holder in $found) { [void]$holderIds.Add($holder.Id) }
        # Read from the direct assignments only, so no group is read for this fact.
        $otherIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($assignment in $otherAssignments) {
            if ([string]$assignment.principalType -ne '#microsoft.graph.user') { continue }
            $user = $users[[string]$assignment.principalId]
            if ($user -and $user.onPremisesSyncEnabled -eq $true -and -not $holderIds.Contains([string]$user.id)) { [void]$otherIds.Add([string]$user.id) }
        }

        $rows = @($found | Sort-Object Name | ForEach-Object Row)
        $facts = [ordered]@{}
        if ($otherIds.Count -gt 0) { $facts['Other roles'] = "$(Format-CAInvCount $otherIds.Count 'synchronized user') $(if ($otherIds.Count -eq 1) { 'holds' } else { 'hold' }) only another role directly; they do not count." }
        if ($partErrors.Count -gt 0) { $facts['Not read'] = "Not every role assignment could be checked: $($partErrors[0])" }
        $unreadText = Format-CAInvUnreadNote -Reasons $unread -Singular 'group'
        if ($unreadText) { $facts['Groups'] = $unreadText.Trim() }
        if ($unresolved.Count -gt 0) { $facts['Not found'] = "$(Format-CAInvCount $unresolved.Count 'other role holder') could not be found among the users: $(@($unresolved | Select-Object -First 3) -join ', ').$(if ($unresolved.Count -gt 3) { ' The raw data lists them all.' })" }
        $facts['Read'] = "$(Format-CAInvCount $privilegedAssignments.Count 'privileged role assignment')."
        $evidence = @([pscustomobject]@{
                assignments = @($privilegedAssignments)
                groupMembers = @($groups.Keys | ForEach-Object { [pscustomobject]@{ groupId = $_; members = @($groups[$_]) } })
                notFound = @($unresolved)
                users = @($holderUsers | Sort-Object id -Unique | Select-Object -First 500 -Property id, userPrincipalName, userType, accountEnabled, onPremisesSyncEnabled)
            })
        $common = @{ Table = $rows; Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($synced.Count -gt 0) {
            $direct = @($found | Where-Object { $_.Row.Through -eq 'Direct' })
            $byGroup = @($found | Where-Object { $_.Row.Through -ne 'Direct' })
            $roles = Format-CAInvFixName @($found | ForEach-Object { $_.Row.Role })
            $who = Format-CAInvFixName @($synced | ForEach-Object Name)
            $steps = [System.Collections.Generic.List[string]]::new()
            $steps.Add("Create a cloud-only administrator account in this tenant for $who, with phishing-resistant MFA.")
            if ($pim) { $steps.Add("Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open $roles, and choose **Add assignments** for the new account.") }
            else { $steps.Add("Go to **Entra ID** > **Roles & admins**, open $roles, and choose **Add assignments** for the new account.") }
            $steps.Add("Let $who sign in with the new account and check that the work of the role still gets done.")
            if ($direct.Count -gt 0) {
                $directRoles = Format-CAInvFixName @($direct | ForEach-Object { $_.Row.Role })
                $directWho = Format-CAInvFixName @($direct | ForEach-Object Name)
                if ($pim) { $steps.Add("Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open $directRoles, and **Remove** $directWho under **Eligible roles** or **Active roles**.") }
                else { $steps.Add("Go to **Entra ID** > **Roles & admins**, open $directRoles, select $directWho and choose **Remove assignment**.") }
            }
            if ($byGroup.Count -gt 0) {
                $steps.Add("Remove $(Format-CAInvFixName @($byGroup | ForEach-Object Name)) from $(Format-CAInvFixName @($byGroup | ForEach-Object { $_.Row.Through -replace '^Group ' })). Look first at what else the group gives access to.")
            }
            $fix = Format-CAInvFix -Goal 'let every privileged role be held by a cloud-only account.' -Steps $steps -WatchOut @(
                'Remove the role from the synchronized account only after the new account works.'
                'Keep somebody who can manage roles, so that nobody is locked out while you change them.'
            ) -Link ([ordered]@{ 'Remove Microsoft Entra role assignments' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-remove-assignment' })
            $affected = @($synced | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $synced.Count 'synchronized account') $(if ($synced.Count -eq 1) { 'holds' } else { 'hold' }) a privileged role, so a takeover of your on-premises directory reaches your tenant." -Expected 'No synchronized account holds a privileged role.' -AffectedObjects $affected -AffectedObjectType Users -Fix $fix @common
        }
        if ($partErrors.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'No synchronized account with a privileged role was found, but not every role assignment could be checked.' -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "No synchronized account was found, but the members of $(Format-CAInvCount $unread.Count 'group') with a privileged role could not be read." -Fix (Get-CAInvReadFix -Permission 'Group.Read.All', 'User.Read.All') @common
        }
        if ($unresolved.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'find out what the role holders are that are not among the users.' -Steps @(
                'Open the raw data and take the ids under `notFound`.'
                'Search each id under **Entra ID** > **Users** and **Deleted users**.'
                'Is the account gone? Then remove its role assignment under **Entra ID** > **Roles & admins**.'
                'Run the test again.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary "No synchronized account was found, but $(Format-CAInvCount $unresolved.Count 'role holder') could not be found among the users." -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary 'No synchronized account holds a privileged role.' -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether a privileged role is held by a synchronized account could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
