function Test-MpCAInvIdentity25 {
    [MaesterTest(Id='MP.CA.Inv.Identity-25',Title='No guest holds a privileged role',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/fundamentals/zero-trust-protect-tenants',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # The privileged label exists only in beta (Learn, privileged roles and permissions).
        $privileged = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions' -ApiVersion beta -Filter 'isPrivileged eq true')
        if ($privileged.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No privileged roles returned' -Summary 'Graph returned no role with the privileged label. Global Administrator always has it, so the read is incomplete.' }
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
        if ($assignments.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No role assignments read' -Summary 'No role assignment was read. A tenant always has a Global Administrator, so the read is incomplete.' }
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
        $note = if ($external.Count -gt 0) { " $(Format-CAInvCount $external.Count 'external member') $(if ($external.Count -eq 1) { 'holds' } else { 'hold' }) one too; the table lists them, and they do not count as guests." } else { '' }

        if ($guests.Count -gt 0) {
            if ($partErrors.Count -gt 0) { $note += " Not every role assignment could be checked: $($partErrors[0])" }
            $note += Format-CAInvUnreadNote -Reasons $unread -Singular 'group'
            if ($unresolved.Count -gt 0) { $note += " $(Format-CAInvCount $unresolved.Count 'other role holder') could not be found among the users." }
            $affected = @($guests | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $guests.Count 'guest') $(if ($guests.Count -eq 1) { 'holds' } else { 'hold' }) a privileged role, so whoever takes over that guest account can change your tenant.$note" -Table $rows -Expected 'No guest holds a privileged role. Remove the role, or give the person an administrator account in this tenant.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $rows
        }
        if ($partErrors.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Role assignments not fully read' -Summary "No guest with a privileged role was found, but not every role assignment could be checked: $($partErrors[0])$note" -Table $rows
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Group with a privileged role not read' -Summary "No guest with a privileged role was found, but the members of $(Format-CAInvCount $unread.Count 'group') with such a role could not be read: $($unread[0])$note" -Table $rows
        }
        if ($unresolved.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Role holder not found' -Summary "No guest with a privileged role was found, but $(Format-CAInvCount $unresolved.Count 'role holder') could not be found among the users, so it is not known whether that is a guest.$note" -Table $rows
        }
        Complete-CAInvTest -Passed $true -Summary "No guest holds a privileged role.$note" -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether a guest holds a privileged role could not be checked: $($_.Exception.Message)" }
}
