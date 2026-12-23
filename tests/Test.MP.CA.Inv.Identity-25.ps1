function Test-MpCAInvIdentity25 {
    [MaesterTest(Id='MP.CA.Inv.Identity-25',Title='No guest holds a privileged role',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/fundamentals/zero-trust-protect-tenants',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    try {
        # The privileged label exists only in beta (Learn, privileged roles and permissions).
        $privileged = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions' -ApiVersion beta -Filter 'isPrivileged eq true')
        if ($privileged.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No privileged roles returned' -Summary 'Graph returned no role with the privileged label. Global Administrator always has it, so the read is incomplete.' -Evidence @([pscustomobject]@{ privilegedRoles = @() }) -Fix (Get-CAInvReadFix -Permission $permission) }
        $privilegedIds = @($privileged | ForEach-Object { [string]$_.id; [string]$_.templateId } | Where-Object { $_ } | Select-Object -Unique)

        # ZT 22128 reads the PIM schedules with Entra ID P2 or Governance, and the plain role assignments without it.
        # A read that fails never hides a guest that another read proves, so its reason is kept until the verdict.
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
        if ($assignments.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No role assignments read' -Summary 'No role assignment was read. A tenant always has a Global Administrator, so the read is incomplete.' -Evidence @([pscustomobject]@{ privilegedRoles = @($privileged); assignments = @() }) -Fix (Get-CAInvReadFix -Permission $permission) }
        # A role that could not be read can be privileged. It only matters when a user or a group holds it.
        foreach ($roleError in @($assignments | Where-Object { (Get-CAInvProperty -InputObject $_ -Path 'roleError' -Default '') -and $_.principalType -notin '#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity', '#microsoft.graph.agentIdentityBlueprintPrincipal', '#microsoft.graph.agentUser' } | ForEach-Object roleError | Select-Object -Unique)) { $partErrors.Add($roleError) }
        $assignments = @($assignments | Where-Object { $_.roleDefinitionId -in $privilegedIds -or $_.roleTemplate -in $privilegedIds -or (Get-CAInvProperty -InputObject $_ -Path 'isPrivileged' -Default $false) -eq $true })

        $users = @{}
        foreach ($user in @(Read-CAInvDirectoryUser)) { if ($user.id) { $users[[string]$user.id] = $user } }

        $unread = [System.Collections.Generic.List[string]]::new()
        $unresolved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $found = [System.Collections.Generic.List[object]]::new()
        $groups = @{}
        $names = Get-CAInvGuestTypeNames
        foreach ($assignment in $assignments) {
            $through = 'Direct'
            $members = @([pscustomobject]@{ id = [string]$assignment.principalId; type = [string]$assignment.principalType })
            if ([string]$assignment.principalType -eq '#microsoft.graph.group') {
                $groupId = [string]$assignment.principalId
                $through = "Group $(if ($assignment.principalName) { $assignment.principalName } else { $groupId })"
                if (-not $groups.ContainsKey($groupId)) {
                    # A deleted group has no members. A group that cannot be read never hides a guest found elsewhere.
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
                    # Service principals and devices are no guests. A user, or a type Graph does not return, stays unknown.
                    if (-not $member.type -or $member.type -eq '#microsoft.graph.user') { [void]$unresolved.Add([string]$member.id) }
                    continue
                }
                $guestType = Get-CAInvUserGuestType -User $user
                if (-not $guestType) { continue }
                $found.Add([pscustomobject]@{
                    Id = [string]$user.id
                    Name = [string]$user.userPrincipalName
                    IsGuest = [string]$user.userType -eq 'Guest'
                    User = $user
                    Row = [pscustomobject]@{
                        User = [string]$user.userPrincipalName
                        'User type' = "$($names[$guestType] -replace ' users$')$(if ([string]$user.userType -ne 'Guest') { ' (not counted)' })"
                        Role = [string]$assignment.roleName
                        Assignment = $(if ($assignment.assignmentType -eq 'Eligible') { 'Eligible' } elseif ($assignment.assignmentType -eq 'Assigned' -and -not $assignment.endDateTime) { 'Permanent' } else { 'Active time-bound' })
                        Through = $through
                        Enabled = [bool]$user.accountEnabled
                    }
                })
            }
        }

        $guests = @($found | Where-Object IsGuest | Sort-Object Id -Unique)
        $external = @($found | Where-Object { -not $_.IsGuest } | Sort-Object Id -Unique)
        $rows = @($found | Sort-Object @{ Expression = 'IsGuest'; Descending = $true }, Name | ForEach-Object { $_.Row })
        $facts = [ordered]@{}
        if ($external.Count -gt 0) { $facts['External members'] = "$(Format-CAInvCount $external.Count 'external member') $(if ($external.Count -eq 1) { 'holds' } else { 'hold' }) one too; they do not count as guests." }
        if ($partErrors.Count -gt 0) { $facts['Not read'] = "Not every role assignment could be checked: $($partErrors[0])" }
        $unreadText = Format-CAInvUnreadNote -Reasons $unread -Singular 'group'
        if ($unreadText) { $facts['Groups'] = $unreadText.Trim() }
        if ($unresolved.Count -gt 0) { $facts['Not found'] = "$(Format-CAInvCount $unresolved.Count 'other role holder') could not be found among the users: $(@($unresolved | Select-Object -First 3) -join ', ').$(if ($unresolved.Count -gt 3) { ' The raw data lists them all.' })" }
        $facts['Read'] = "$(Format-CAInvCount $assignments.Count 'privileged role assignment')."
        $evidence = @([pscustomobject]@{
                assignments = @($assignments)
                groupMembers = @($groups.Keys | ForEach-Object { [pscustomobject]@{ groupId = $_; members = @($groups[$_]) } })
                notFound = @($unresolved)
                users = @(Get-CAInvGuestEvidenceUser @($found | ForEach-Object User | Sort-Object id -Unique))
            })
        $common = @{ Table = $rows; Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($guests.Count -gt 0) {
            $mine = @($found | Where-Object IsGuest | ForEach-Object { $_.Row })
            $direct = @($mine | Where-Object Through -eq 'Direct')
            $byGroup = @($mine | Where-Object Through -ne 'Direct')
            $steps = [System.Collections.Generic.List[string]]::new()
            $steps.Add('Ask the owner of the work whether the guest still needs the role.')
            $steps.Add('If so, first create a separate administrator account in this tenant, with phishing-resistant MFA and only that role.')
            if ($direct.Count -gt 0) {
                $role = Format-CAInvFixName @($direct | ForEach-Object Role)
                $who = Format-CAInvFixName @($direct | ForEach-Object User)
                if ($pim) { $steps.Add("Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open $role, and **Remove** $who under **Eligible roles** or **Active roles**.") }
                else { $steps.Add("Go to **Entra ID** > **Roles & admins**, open $role, select $who and choose **Remove assignment**.") }
            }
            if ($byGroup.Count -gt 0) {
                $steps.Add("Remove $(Format-CAInvFixName @($byGroup | ForEach-Object User)) from $(Format-CAInvFixName @($byGroup | ForEach-Object { $_.Through -replace '^Group ' })). Look first at what else the group gives access to.")
            }
            $fix = Format-CAInvFix -Goal "take the privileged role away from $(Format-CAInvFixName @($guests | ForEach-Object Name))." -Steps $steps -WatchOut @(
                'Check that somebody else can do the work of the role before you remove it.'
                'Changing the user type to Member makes this check pass, but the home organization still protects the account.'
            ) -Link ([ordered]@{ 'Remove Microsoft Entra role assignments' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-remove-assignment' })
            $affected = @($guests | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $guests.Count 'guest') $(if ($guests.Count -eq 1) { 'holds' } else { 'hold' }) a privileged role, so a takeover of that account reaches your tenant." -Expected 'No guest holds a privileged role.' -AffectedObjects $affected -AffectedObjectType Users -Fix $fix @common
        }
        if ($partErrors.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Role assignments not fully read' -Summary 'No guest with a privileged role was found, but not every role assignment could be checked.' -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Group with a privileged role not read' -Summary "No guest was found, but the members of $(Format-CAInvCount $unread.Count 'group') with a privileged role could not be read." -Fix (Get-CAInvReadFix -Permission 'Group.Read.All', 'User.Read.All') @common
        }
        if ($unresolved.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'find out what the role holders are that are not among the users.' -Steps @(
                'Open the raw data and take the ids under `notFound`.'
                'Search each id under **Entra ID** > **Users** and **Deleted users**.'
                'Is the account gone? Then remove its role assignment under **Entra ID** > **Roles & admins**.'
                'Run the test again.'
            )
            return Complete-CAInvTest -Skipped -SkipReason 'Role holder not found' -Summary "No guest was found, but $(Format-CAInvCount $unresolved.Count 'role holder') could not be found among the users." -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary 'No guest holds a privileged role.' -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether a guest holds a privileged role could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
