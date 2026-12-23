function Test-CAInvPolicyIncludesUser {
    <#
    .SYNOPSIS
    True when the user assignment of the policy includes the user: includeUsers holds 'All' or the user id, an
    included group has the user as a transitive member, or the policy includes any directory role.
    .DESCRIPTION
    Decides on inclusion only and ignores exclusions. Anything else does not include a member user: 'None',
    'AllAgentIdUsers', guests or external users only, or no user include at all (a policy for workload or agent
    identities). That way a policy aimed at agents is left out even when Graph returns no agent fields.
    Role membership is not resolved: any included role counts as including the user, the safe side for an
    emergency account that holds Global Administrator. Only a custom role does not count: Conditional Access does not
    support it (Get-CAInvPolicyRoleKind).
    -Membership maps group ids to transitive member ids (Read-CAInvIdentityMembership). A group that is not in it is
    read with Get-CAInvGroupMemberSet. A group that cannot be read does not stop the others: a match in another group
    wins, and without a match the first read error is thrown as text.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $UserId,
        [hashtable] $Membership = @{}
    )
    $includeUsers = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @() | Where-Object { $_ })
    if ($includeUsers -contains 'All' -or $includeUsers -contains $UserId) { return $true }
    $unread = ''
    foreach ($roleId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ })) {
        $kind = Get-CAInvPolicyRoleKind -RoleId ([string]$roleId)
        if ($kind -eq 'BuiltIn') { return $true }
        if ($kind -eq 'Unknown' -and -not $unread) { $unread = "The definition of role $roleId could not be read, so it is not known whether the policy applies to its holders." }
    }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ })) {
        if ($Membership.ContainsKey($groupId)) {
            if ($UserId -in @($Membership[$groupId])) { return $true }
            continue
        }
        try { if ((Get-CAInvGroupMemberSet -GroupId $groupId).Ids.Contains($UserId)) { return $true } }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if (-not $unread) { $unread = [string]$_.Exception.Message }
        }
    }
    if ($unread) { throw $unread }
    return $false
}

function Get-CAInvPolicyExcludedId {
    <#
    .SYNOPSIS
    The user ids that a policy excludes: excludeUsers, the transitive members of excludeGroups and the active holders
    of excludeRoles.
    .DESCRIPTION
    Returns Ids (a case-insensitive set) and Unread (the first read error as text, or ''). Each group and role is read
    in its own try, so one that cannot be read does not hide the others; the ids it would have added are missing, which
    is what Unread tells. Doubt (user id -> text) holds the holders of a role of which it is not known whether it is custom:
    a custom role excludes nobody. Ask Get-CAInvExclusionDoubt per user. Guest types (excludeGuestsOrExternalUsers) are not resolved.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Policy)
    $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unread = ''
    $doubt = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeUsers' -Default @() | Where-Object { $_ })) { [void]$ids.Add([string]$id) }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })) {
        try { foreach ($member in @((Get-CAInvGroupMemberSet -GroupId ([string]$groupId)).Ids)) { [void]$ids.Add([string]$member) } }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if (-not $unread) { $unread = [string]$_.Exception.Message }
        }
    }
    foreach ($roleId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })) {
        $holders = Get-CAInvPolicyRoleHolder -RoleId ([string]$roleId)
        if ($holders.Error) { if (-not $unread) { $unread = $holders.Error }; continue }
        foreach ($holder in $holders.Set) {
            if ($holders.Doubt) { $doubt[[string]$holder] = "The definition of role $roleId could not be read, so it is not known whether the policy excludes its holders." }
            else { [void]$ids.Add([string]$holder) }
        }
    }
    [pscustomobject]@{ Ids = $ids; Unread = $unread; Doubt = $doubt }
}

function Get-CAInvExclusionDoubt {
    <#
    .SYNOPSIS
    Why it is not known whether a policy excludes a user that is not in Ids of Get-CAInvPolicyExcludedId, or ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Excluded, [Parameter(Mandatory)] [string] $UserId)
    if ($Excluded.Ids.Contains($UserId)) { return '' }
    if ($Excluded.Unread) { return [string]$Excluded.Unread }
    [string]$Excluded.Doubt[$UserId]
}

function Read-CAInvRoleInstance {
    <#
    .SYNOPSIS
    All active role assignments of the tenant, on every scope, grouped by role, read once per run.
    .DESCRIPTION
    Reads roleManagement/directory/roleAssignmentScheduleInstances, or roleAssignments in a tenant without PIM, and keeps
    them in the run store RoleHolders, key __instances. A failed read is kept for the run as well.
    .OUTPUTS
    A hashtable with ByRole (role definition id -> list of assignments with their principal) and Error (text or '').
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvRoleInstance'
    $store = Get-CAInvRunStore -Name RoleHolders
    if (-not $store.ContainsKey('__instances')) {
        try {
            $byRole = @{}
            $instances = @(if (Test-CAInvPimAvailable) { Read-CAInvGraph -Uri 'roleManagement/directory/roleAssignmentScheduleInstances' -QueryParameters @{ '$expand' = 'principal' } -ApiVersion v1.0 }
                else { Read-CAInvPlainRoleAssignment })
            foreach ($instance in $instances) {
                if (-not $instance) { continue }
                $role = [string](Get-CAInvProperty -InputObject $instance -Path 'roleDefinitionId' -Default '')
                if (-not $byRole.ContainsKey($role)) { $byRole[$role] = [System.Collections.Generic.List[object]]::new() }
                $byRole[$role].Add($instance)
            }
            $store['__instances'] = @{ ByRole = $byRole; Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store['__instances'] = @{ ByRole = @{}; Error = [string]$_.Exception.Message }
        }
    }
    $store['__instances']
}

function Get-CAInvRoleInstanceMember {
    <#
    .SYNOPSIS
    The user ids behind one role assignment: the user, or the transitive members of the group.
    .DESCRIPTION
    Service principals and agent principals give nothing. Throws when the group cannot be read or the type of the
    principal is unknown. -RoleId is only named in that error.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [object] $Instance, [Parameter(Mandatory)] [string] $RoleId)
    $principalId = [string](Get-CAInvProperty -InputObject $Instance -Path 'principalId' -Default '')
    switch ([string](Get-CAInvProperty -InputObject $Instance -Path 'principal.@odata.type' -Default '')) {
        '#microsoft.graph.user' { $principalId }
        '#microsoft.graph.group' { foreach ($member in @((Get-CAInvGroupMemberSet -GroupId $principalId).Ids)) { [string]$member } }
        '#microsoft.graph.servicePrincipal' { }
        # The PIM schedules return an agent identity with its own type; roleAssignments returns it as a service principal.
        '#microsoft.graph.agentIdentity' { }
        '#microsoft.graph.agentIdentityBlueprintPrincipal' { }
        # Learn: policies for users do not apply to the user account of an agent.
        '#microsoft.graph.agentUser' { }
        default { throw "The principal type of an assignment of role $RoleId could not be read." }
    }
}

function Get-CAInvRoleHolderIds {
    <#
    .SYNOPSIS
    Ids of the users that actively hold a directory role at tenant scope, with group principals expanded to their
    transitive members.
    .DESCRIPTION
    Conditional Access targets users actively assigned a role (Microsoft Learn), so eligible assignments that are
    not activated, administrative-unit scoped assignments and service principals are left out. Reads
    roleManagement/directory/roleAssignmentScheduleInstances, or roleAssignments in a tenant without PIM (no Entra ID P2
    or Governance), once per run (all active assignments, grouped by role,
    run store RoleHolders key __instances) instead of once per role; a failed read is kept for the run as well and
    throws on every call. Group members come from Get-CAInvGroupMemberSet, so a group is read once per run whatever
    reads it.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $RoleId)
    Write-CAInvTrace 'helper Get-CAInvRoleHolderIds'
    $store = Get-CAInvRunStore -Name RoleHolders
    $all = Read-CAInvRoleInstance
    if (-not $store.ContainsKey($RoleId)) {
        try {
            if ($all.Error) { throw $all.Error }
            $ids = [System.Collections.Generic.List[string]]::new()
            foreach ($instance in @($all.ByRole[$RoleId])) {
                if (-not $instance -or [string](Get-CAInvProperty -InputObject $instance -Path 'directoryScopeId' -Default '') -ne '/') { continue }
                foreach ($id in @(Get-CAInvRoleInstanceMember -Instance $instance -RoleId $RoleId)) { $ids.Add([string]$id) }
            }
            $store[$RoleId] = @{ Ids = @($ids | Where-Object { $_ } | Select-Object -Unique); Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store[$RoleId] = @{ Ids = @(); Error = [string]$_.Exception.Message }
        }
    }
    if ($store[$RoleId].Error) { throw "The active holders of role $RoleId could not be read: $($store[$RoleId].Error)" }
    @($store[$RoleId].Ids)
}

function Get-CAInvRoleName {
    # Display names for role template ids: the tenant's role definitions, else config/admin-roles.json, else the id.
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()] [string[]] $Id)
    if (-not $script:CAInvRoleNameCache) {
        $cache = @{}
        try {
            foreach ($definition in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)) {
                $template = [string](Get-CAInvProperty -InputObject $definition -Path 'templateId' -Default '')
                $name = [string](Get-CAInvProperty -InputObject $definition -Path 'displayName' -Default '')
                if ($template -and $name) { $cache[$template] = $name }
            }
        }
        catch { Write-Verbose "Role names could not be read: $($_.Exception.Message)" }
        if ($cache.Count -gt 0) { $script:CAInvRoleNameCache = $cache }
        else {
            $known = Get-CAInvProperty -InputObject (Read-CAInvConfig -Name 'admin-roles') -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
            foreach ($property in @($known.PSObject.Properties)) { $cache[[string]$property.Value] = [string]$property.Name }
        }
        $names = $cache
    }
    else { $names = $script:CAInvRoleNameCache }
    $result = @{}
    foreach ($roleId in @($Id | Where-Object { $_ })) { $result[$roleId] = if ($names.ContainsKey($roleId)) { $names[$roleId] } else { $roleId } }
    $result
}

function Format-CAInvNameList {
    # "a, b and c" for the first three names, then how many more.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()] [string[]] $Names)
    $shown = @($Names | Select-Object -First 3)
    $text = if ($shown.Count -le 1) { [string]($shown -join '') } else { "$(@($shown | Select-Object -First ($shown.Count - 1)) -join ', ') and $($shown[-1])" }
    if ($Names.Count -gt 3) { $text = "$(@($shown) -join ', ') and $($Names.Count - 3) more" }
    $text
}

function Test-CAInvPolicyOnlyGuests {
    <#
    .SYNOPSIS
    True when the policy includes guests or external users and nobody else, so a change to it does not reach employees.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    Write-CAInvTrace 'helper Test-CAInvPolicyOnlyGuests'
    $users = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @() | Where-Object { $_ -and $_ -ne 'None' })
    $others = @($users | Where-Object { $_ -ne 'GuestsOrExternalUsers' }) +
        @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ }) +
        @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ })
    $types = Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default ''
    $others.Count -eq 0 -and ($users.Count -gt 0 -or -not [string]::IsNullOrEmpty([string]$types))
}

function Test-CAInvPolicyOnlyStepUp {
    <#
    .SYNOPSIS
    True when the policy targets only an authentication context, so a normal sign-in never meets it.
    .DESCRIPTION
    Learn (developer guide to authentication context): such a policy applies when an app or action asks for the context,
    for example a SharePoint site, a role activation in PIM or a protected action. When no policy applies to the user, the
    context is granted without a control. So excluding a user or platform from it opens the step instead of closing it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    $target = 'conditions.applications'
    $contexts = @(Get-CAInvProperty -InputObject $Policy -Path "$target.includeAuthenticationContextClassReferences" -Default @() | Where-Object { $_ })
    $others = @(Get-CAInvProperty -InputObject $Policy -Path "$target.includeApplications" -Default @() | Where-Object { $_ -and $_ -ne 'None' }) +
        @(Get-CAInvProperty -InputObject $Policy -Path "$target.includeUserActions" -Default @() | Where-Object { $_ }) +
        @(Get-CAInvProperty -InputObject $Policy -Path "$target.applicationFilter.mode" -Default '' | Where-Object { $_ -eq 'include' })
    $contexts.Count -gt 0 -and $others.Count -eq 0
}

function Test-CAInvPolicyNoTarget {
    # True when a policy targets None and nothing else, so it applies to no sign-in. A target that is missing is not proof.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    $target = 'conditions.applications'
    $apps = @(Get-CAInvProperty -InputObject $Policy -Path "$target.includeApplications" -Default @() | Where-Object { $_ })
    $others = @(foreach ($name in 'includeUserActions', 'includeAuthenticationContextClassReferences') { Get-CAInvProperty -InputObject $Policy -Path "$target.$name" -Default @() | Where-Object { $_ } })
    $apps.Count -gt 0 -and @($apps | Where-Object { $_ -ne 'None' }).Count -eq 0 -and $others.Count -eq 0 -and
        [string](Get-CAInvProperty -InputObject $Policy -Path "$target.applicationFilter.mode" -Default '') -ne 'include'
}

function Get-CAInvPolicyTiming {
    <#
    .SYNOPSIS
    Whether these policies stop people Now, Later (all in report-only) or Mixed, with the number that is on.
    .DESCRIPTION
    The design judgement counts a report-only policy of the target set as on, but such a policy stops nobody yet.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy)
    Write-CAInvTrace 'helper Get-CAInvPolicyTiming'
    $all = @($Policy | Where-Object { $_ })
    $on = @($all | Where-Object { (Test-CAInvPolicyEnabled $_) -and -not (Get-CAInvProperty -InputObject $_ -Path 'caiInvPromoted' -Default $false) }).Count
    [pscustomobject]@{ When = $(if ($on -eq 0) { 'Later' } elseif ($on -eq $all.Count) { 'Now' } else { 'Mixed' }); On = $on; Once = $(if ($all.Count -eq 1) { 'once it is on' } else { 'once they are on' }) }
}

function Get-CAInvStepUpNote {
    <#
    .SYNOPSIS
    The line that says which of these policies do not affect a normal sign-in, because they target None or only an
    authentication context; empty when there is none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy)
    Write-CAInvTrace 'helper Get-CAInvStepUpNote'
    $none = @($Policy | Where-Object { $_ -and (Test-CAInvPolicyNoTarget $_) } | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
    $names = @($Policy | Where-Object { $_ -and (Test-CAInvPolicyOnlyStepUp $_) } | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
    @(
        if ($none.Count -gt 0) { "$(Format-CAInvFixName $none) $(if ($none.Count -eq 1) { 'targets' } else { 'target' }) no resource (None), so no sign-in meets $(if ($none.Count -eq 1) { 'it' } else { 'them' })." }
        if ($names.Count -gt 0) { "$(Format-CAInvFixName $names) $(if ($names.Count -eq 1) { 'applies' } else { 'apply' }) only when an app or action asks for the authentication context, such as a SharePoint site or a role activation. A normal sign-in is not affected." }
    ) -join ' '
}

function Get-CAInvPolicyLimitNote {
    <#
    .SYNOPSIS
    The line that says which of these policies apply to only part of the sign-ins, and to which part; empty when there is none.
    .DESCRIPTION
    A result that says that a policy stops someone uses it: with a condition, a user action or chosen apps, it does so only there.
    -Allow names the conditions that the result already shows, as in Get-CAInvPolicyNarrowing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy, [string[]] $Allow = @())
    Write-CAInvTrace 'helper Get-CAInvPolicyLimitNote'
    $parts = @(foreach ($item in @($Policy | Where-Object { $_ })) {
            $limits = @(
                $apps = @(Get-CAInvProperty -InputObject $item -Path 'conditions.applications.includeApplications' -Default @() | Where-Object { $_ -and $_ -ne 'None' })
                if (@(Get-CAInvProperty -InputObject $item -Path 'conditions.applications.includeUserActions' -Default @() | Where-Object { $_ }).Count -gt 0) { 'a user action' }
                elseif ($apps -notcontains 'All' -and ($apps.Count -gt 0 -or [string](Get-CAInvProperty -InputObject $item -Path 'conditions.applications.applicationFilter.mode' -Default '') -eq 'include')) { 'chosen apps' }
                Get-CAInvPolicyNarrowing -Policy $item -Allow $Allow | ForEach-Object Label
            )
            if ($limits.Count -gt 0) { [pscustomobject]@{ Name = [string]$item.displayName; Limits = $limits -join ', ' } }
        })
    # Policies with the same limits share a line.
    @($parts | Group-Object Limits | ForEach-Object { "$(Format-CAInvFixName @($_.Group.Name)) (limited by $($_.Name))" }) -join '; '
}
