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
    emergency account that holds Global Administrator. -IgnoreRoles takes the other side: an included role never
    counts, for a caller that must prove the user is covered.
    -Membership maps group ids to transitive member ids (Read-CAInvIdentityMembership); a missing group is read.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $UserId,
        [hashtable] $Membership = @{},
        [switch] $IgnoreRoles
    )
    $includeUsers = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @() | Where-Object { $_ })
    if ($includeUsers -contains 'All' -or $includeUsers -contains $UserId) { return $true }
    if (-not $IgnoreRoles -and @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ }).Count -gt 0) { return $true }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ })) {
        if (-not $Membership.ContainsKey($groupId)) {
            $Membership[$groupId] = @((Read-CAInvIdentityMembership -GroupIds @($groupId))[$groupId])
        }
        if ($UserId -in @($Membership[$groupId])) { return $true }
    }
    return $false
}

function Get-CAInvMemberIds {
    # Transitive member ids of a group, read once into -Membership.
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $GroupId, [Parameter(Mandatory)] [hashtable] $Membership)
    if (-not $Membership.ContainsKey($GroupId)) {
        $Membership[$GroupId] = @((Read-CAInvIdentityMembership -GroupIds @($GroupId))[$GroupId])
    }
    @($Membership[$GroupId] | Where-Object { $_ } | ForEach-Object { [string]$_ })
}

function Test-CAInvGroupGone {
    <#
    .SYNOPSIS
    True when the group no longer exists: Graph returns 404 on its transitive members, the rule
    Read-CAInvIdentityMembership and Test-CAInvGraphNotFound apply for Foundation-05, Identity-06 and Identity-08.
    .DESCRIPTION
    The members read along the way go into -Membership (a deleted group has none). Each group is read once into
    -Cache. Any other read error throws.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $GroupId, [hashtable] $Membership = @{}, [hashtable] $Cache = @{})
    if (-not $Cache.ContainsKey($GroupId)) {
        $gone = @()
        $members = Read-CAInvIdentityMembership -GroupIds @($GroupId) -MissingGroupIds ([ref]$gone)
        if (-not $Membership.ContainsKey($GroupId)) { $Membership[$GroupId] = @($members[$GroupId]) }
        $Cache[$GroupId] = $GroupId -in @($gone)
    }
    [bool]$Cache[$GroupId]
}

function Get-CAInvRoleHolderIds {
    <#
    .SYNOPSIS
    Ids of the users that actively hold a directory role at tenant scope, with group principals expanded to their
    transitive members.
    .DESCRIPTION
    Conditional Access targets users actively assigned a role (Microsoft Learn), so eligible assignments that are
    not activated, administrative-unit scoped assignments and service principals are left out. Reads
    roleManagement/directory/roleAssignmentScheduleInstances filtered on roleDefinitionId once per role and run
    (run store RoleHolders); a failed read is kept for the run as well and throws on every call. Group members come
    from Get-CAInvGroupMemberSet, so a group is read once per run whatever reads it.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $RoleId)
    $store = Get-CAInvRunStore -Name RoleHolders
    if (-not $store.ContainsKey($RoleId)) {
        try {
            $ids = [System.Collections.Generic.List[string]]::new()
            $filter = "roleDefinitionId eq '$($RoleId -replace "'", "''")'"
            foreach ($instance in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleAssignmentScheduleInstances' -Filter $filter -QueryParameters @{ '$expand' = 'principal' } -ApiVersion v1.0)) {
                if (-not $instance -or [string](Get-CAInvProperty -InputObject $instance -Path 'directoryScopeId' -Default '') -ne '/') { continue }
                $principalId = [string](Get-CAInvProperty -InputObject $instance -Path 'principalId' -Default '')
                switch ([string](Get-CAInvProperty -InputObject $instance -Path 'principal.@odata.type' -Default '')) {
                    '#microsoft.graph.user' { $ids.Add($principalId) }
                    '#microsoft.graph.group' { foreach ($member in @((Get-CAInvGroupMemberSet -GroupId $principalId).Ids)) { $ids.Add([string]$member) } }
                    '#microsoft.graph.servicePrincipal' { }
                    default { throw "The principal type of an assignment of role $RoleId could not be read." }
                }
            }
            $store[$RoleId] = @{ Ids = @($ids | Where-Object { $_ } | Select-Object -Unique); Error = '' }
        }
        catch { $store[$RoleId] = @{ Ids = @(); Error = [string]$_.Exception.Message } }
    }
    if ($store[$RoleId].Error) { throw "The active holders of role $RoleId could not be read: $($store[$RoleId].Error)" }
    @($store[$RoleId].Ids)
}

function Get-CAInvPolicyRoleExcludedIds {
    # The ids among -UserIds that the policy leaves out because they actively hold a role in its excludeRoles.
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [object] $Policy,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $UserIds,
        [hashtable] $Membership = @{}
    )
    $ids = @($UserIds | Where-Object { $_ })
    if ($ids.Count -eq 0) { return @() }
    $dropped = @(foreach ($roleId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })) {
            $holders = @(Get-CAInvRoleHolderIds -RoleId ([string]$roleId))
            $ids | Where-Object { $_ -in $holders }
        })
    @($dropped | Select-Object -Unique)
}

function Test-CAInvPolicyExcludesRoles {
    # True when the policy excludes at least one directory role.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ }).Count -gt 0
}

function Test-CAInvPolicyCoversPrincipal {
    <#
    .SYNOPSIS
    True when the policy includes the excluded user, group or role and does not exclude it.
    .DESCRIPTION
    -Broad says the policy includes the whole population of the check (All users, or for a guest check every
    user of the guest type), so it covers any principal it does not exclude.
    A user is covered by its id or a group it is a transitive member of; it is excluded by its id or a group it
    is a transitive member of. An included role does not cover a user. A group or role is covered only by that
    same group or role.
    Excluded roles are resolved from active assignments (Get-CAInvRoleHolderIds): the policy does not cover a user
    who actively holds a role it excludes, a group with such a transitive member, or a role with such a holder.
    -RoleGap, when given, receives the policy name and the ids it leaves out that way. A failed read throws.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [ValidateSet('User', 'Group', 'Role')] [string] $Type,
        [switch] $Broad,
        [hashtable] $Membership = @{},
        [hashtable] $RoleGap
    )
    $excludeGroups = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })
    $excludeRoles = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })
    switch ($Type) {
        'User' {
            if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeUsers' -Default @()) -contains $Id) { return $false }
            foreach ($groupId in $excludeGroups) {
                if ($Id -in @(Get-CAInvMemberIds -GroupId $groupId -Membership $Membership)) { return $false }
            }
            if (-not ([bool]$Broad -or (Test-CAInvPolicyIncludesUser -Policy $Policy -UserId $Id -Membership $Membership -IgnoreRoles))) { return $false }
        }
        'Group' {
            if ($excludeGroups -contains $Id) { return $false }
            if (-not ([bool]$Broad -or @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @()) -contains $Id)) { return $false }
        }
        'Role' {
            if ($excludeRoles -contains $Id) { return $false }
            if (-not ([bool]$Broad -or @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @()) -contains $Id)) { return $false }
        }
    }
    if ($excludeRoles.Count -eq 0) { return $true }
    $userIds = switch ($Type) {
        'User' { @($Id) }
        'Group' { @(Get-CAInvMemberIds -GroupId $Id -Membership $Membership) }
        'Role' { @(Get-CAInvRoleHolderIds -RoleId $Id) }
    }
    $dropped = @(Get-CAInvPolicyRoleExcludedIds -Policy $Policy -UserIds $userIds -Membership $Membership)
    if ($dropped.Count -eq 0) { return $true }
    if ($null -ne $RoleGap) { $RoleGap[[string]$Policy.displayName] = $dropped }
    $false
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

function Test-CAInvPolicyCoversRoleFor {
    <#
    .SYNOPSIS
    True when the policy applies to holders of the role and does not exclude the user or group: it includes All
    users or the role, does not exclude the role, and does not exclude the principal directly or through a group.
    .DESCRIPTION
    Excluded roles are resolved from active assignments: the policy does not count for a user who actively holds a
    role it excludes, or for a group with such a transitive member. -RoleGap, when given, receives the policy name
    and the ids it leaves out that way. A failed read throws.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $RoleId,
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [ValidateSet('User', 'Group')] [string] $Type,
        [hashtable] $Membership = @{},
        [hashtable] $RoleGap
    )
    if (-not (Test-CAInvPolicyIncludesRoles -Policy $Policy -RoleTemplateIds @($RoleId))) { return $false }
    $excludeGroups = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })
    if ($Type -eq 'Group') {
        if ($excludeGroups -contains $Id) { return $false }
    }
    else {
        if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeUsers' -Default @()) -contains $Id) { return $false }
        foreach ($groupId in $excludeGroups) {
            if ($Id -in @(Get-CAInvMemberIds -GroupId $groupId -Membership $Membership)) { return $false }
        }
    }
    if (-not (Test-CAInvPolicyExcludesRoles -Policy $Policy)) { return $true }
    $userIds = if ($Type -eq 'Group') { @(Get-CAInvMemberIds -GroupId $Id -Membership $Membership) } else { @($Id) }
    $dropped = @(Get-CAInvPolicyRoleExcludedIds -Policy $Policy -UserIds $userIds -Membership $Membership)
    if ($dropped.Count -eq 0) { return $true }
    if ($null -ne $RoleGap) { $RoleGap[[string]$Policy.displayName] = $dropped }
    $false
}

function Get-CAInvRoleHolderGap {
    <#
    .SYNOPSIS
    Rows and a sentence for the roles from Get-CAInvUncoveredRoles that are covered, but not for every active holder.
    .DESCRIPTION
    Text names each such role and its holders; Unread names the roles whose holders could not be read.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Gaps,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $RoleMap
    )
    $withHolders = @($Gaps | Where-Object { $_ -and @($_.HolderIds).Count -gt 0 })
    $names = if ($withHolders.Count -gt 0) { Resolve-CAInvName -Id @($withHolders | ForEach-Object { $_.HolderIds }) -Max 50 } else { @{} }
    $found = @($withHolders | ForEach-Object {
            [pscustomobject]@{ Role = [string]$RoleMap[$_.RoleId]; Holders = @($_.HolderIds | ForEach-Object { $names[$_] } | Sort-Object) }
        } | Sort-Object Role)
    $rows = @(foreach ($entry in $found) {
            [pscustomobject][ordered]@{
                Role                       = $entry.Role
                'Holders without coverage' = $entry.Holders -join ', '
                Issue                      = 'Each policy that covers this role excludes another role that these holders actively hold'
            }
        })
    $text = @($found | ForEach-Object { "$($_.Role) ($(Format-CAInvNameList $_.Holders))" }) -join '; '
    $unread = @($Gaps | Where-Object { $_ -and $_.ReadError } | ForEach-Object { [string]$RoleMap[$_.RoleId] } | Sort-Object)
    [pscustomobject]@{ Rows = $rows; Text = $text; Unread = $unread }
}

function Test-CAInvPrincipalHasExternal {
    <#
    .SYNOPSIS
    True when the user is a guest or external user, or the group has one among its transitive members.
    .DESCRIPTION
    A guest has userType Guest; an external member (B2B collaboration member) has #EXT# in its user principal
    name or an externalUserState. Each principal is read once into -Cache. A failed read throws.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [ValidateSet('User', 'Group')] [string] $Type,
        [hashtable] $Cache = @{}
    )
    $key = "$Type|$Id"
    if (-not $Cache.ContainsKey($key)) {
        $select = @{ '$select' = 'id,userType,userPrincipalName,externalUserState' }
        $objects = if ($Type -eq 'User') { @(Read-CAInvGraph -Uri "users/$([uri]::EscapeDataString($Id))" -QueryParameters $select -ApiVersion v1.0) }
            else { @(Read-CAInvGraph -Uri "groups/$([uri]::EscapeDataString($Id))/transitiveMembers" -QueryParameters $select -ApiVersion v1.0) }
        $Cache[$key] = @($objects | Where-Object {
                $_ -and ([string](Get-CAInvProperty -InputObject $_ -Path 'userType' -Default '') -eq 'Guest' -or
                    [string](Get-CAInvProperty -InputObject $_ -Path 'userPrincipalName' -Default '') -like '*#EXT#*' -or
                    [string](Get-CAInvProperty -InputObject $_ -Path 'externalUserState' -Default ''))
            }).Count -gt 0
    }
    [bool]$Cache[$key]
}

function Get-CAInvExclusionCoverage {
    <#
    .SYNOPSIS
    For each user, group and role that an all-users policy excludes: is it an emergency account, or does another
    policy that meets the same check cover it?
    .DESCRIPTION
    -Policies are the enabled policies that meet the check's own requirement, whatever users they target. -Broad
    is the subset that includes everyone the check is about; by default the ones that include All users. Every
    principal a broad policy excludes needs a reason:
    - a configured emergency account (CAInventory.EmergencyAccountId or EmergencyAccountUpn), or a group whose
      transitive members are all configured emergency accounts;
    - or another policy in -Policies that covers it (Test-CAInvPolicyCoversPrincipal).
    - or the Directory Synchronization Accounts role, which Microsoft's Conditional Access templates exclude.
    Microsoft Learn asks to exclude emergency accounts from policies that restrict sign-in; CISA SCuBA
    MS.AAD.2.3 asks that every other excluded user or group is targeted by a policy that meets the requirement.
    Without configured emergency accounts an excluded user or group cannot be told apart from an emergency
    account or a dedicated emergency group, so an uncovered user or group is Investigate; an uncovered role is
    Failed either way. With configured emergency accounts an uncovered user or group is Failed.
    An excluded group that no longer exists (Test-CAInvGroupGone) excludes nobody, so it is no gap; the table says
    so and points to MP.CA.Inv.Foundation-05. When it cannot be read whether the group exists, it is Investigate.
    A deleted group that a compensating policy includes has no members, so it covers nobody.
    'GuestsOrExternalUsers' in excludeUsers is guest-type scope, not a principal, and is left to the check.
    -AdminRoleIds is for checks that measure only these roles: an excluded user or group is then also covered
    when, for every role, another policy includes the role and excludes neither the role nor the principal.
    -GuestsOnly is for checks that measure guests: an excluded user who is not a guest or external user, or a
    group without one, does not matter. When that cannot be read, the principal is Investigate.
    Roles that another policy excludes are resolved from active assignments: that policy does not cover a user who
    actively holds such a role, a group with such a member or a role with such a holder, and the finding names them.
    When the holders cannot be read and no other policy covers the principal, it is Investigate.
    .OUTPUTS
    Verdict (Passed, Failed or Investigate), Rows for the finding table, Summary (a sentence for Failed and
    Investigate), Note (a sentence for Passed when there are exclusions), Expected, and Items with the details.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Broad,
        [hashtable] $Membership = @{},
        [string[]] $AdminRoleIds = @(),
        [switch] $GuestsOnly,
        [hashtable] $GuestCache = @{}
    )
    $Policies = @($Policies | Where-Object { $_ })
    $broadSet = if ($PSBoundParameters.ContainsKey('Broad')) { @($Broad | Where-Object { $_ }) }
        else { @($Policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' }) }

    $excluded = @(foreach ($policy in @($broadSet | Sort-Object { [string]$_.displayName })) {
        foreach ($id in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @() | Where-Object { $_ -and $_ -notin @('GuestsOrExternalUsers', 'None', 'All') })) {
            [pscustomobject]@{ Policy = $policy; Id = [string]$id; Type = 'User' }
        }
        foreach ($id in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })) {
            [pscustomobject]@{ Policy = $policy; Id = [string]$id; Type = 'Group' }
        }
        foreach ($id in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })) {
            [pscustomobject]@{ Policy = $policy; Id = [string]$id; Type = 'Role' }
        }
    })
    $expected = 'Every user, group or role excluded from an all-users policy that meets this check is a configured emergency account (or a group of only emergency accounts), the Directory Synchronization Accounts role, or is included, and not excluded, by another enabled policy that meets the same check. That policy does not exclude a role that the user, a member of the group or a holder of the role actively holds.'
    if ($excluded.Count -eq 0) {
        return [pscustomobject]@{ Verdict = 'Passed'; Rows = @(); Summary = ''; Note = ''; Expected = $expected; Items = @(); EmergencyConfigured = $false }
    }

    $syncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    $needsEmergency = @($excluded | Where-Object { -not ($_.Type -eq 'Role' -and $_.Id -eq $syncRole) }).Count -gt 0
    $emergency = if (-not $needsEmergency) { @() } else { @(Read-CAInvEmergencyAccount | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default '') } | Where-Object { $_ }) }
    $goneCache = @{}
    $items = @(foreach ($entry in $excluded) {
        $status = $null
        if ($entry.Type -eq 'Group') {
            try { if (Test-CAInvGroupGone -GroupId $entry.Id -Membership $Membership -Cache $goneCache) { $status = 'DeletedGroup' } }
            catch { $status = 'GroupReadFailed'; Write-Verbose "Group $($entry.Id) could not be read: $($_.Exception.Message)" }
        }
        if (-not $status -and $entry.Type -eq 'Role' -and $entry.Id -eq $syncRole) { $status = 'SyncRole' }
        elseif (-not $status -and $emergency.Count -gt 0) {
            if ($entry.Type -eq 'User' -and $entry.Id -in $emergency) { $status = 'Emergency' }
            elseif ($entry.Type -eq 'Group') {
                $members = @(Get-CAInvMemberIds -GroupId $entry.Id -Membership $Membership)
                if ($members.Count -gt 0 -and @($members | Where-Object { $_ -notin $emergency }).Count -eq 0) { $status = 'EmergencyGroup' }
            }
        }
        if (-not $status -and $GuestsOnly -and $entry.Type -ne 'Role') {
            try { if (-not (Test-CAInvPrincipalHasExternal -Id $entry.Id -Type $entry.Type -Cache $GuestCache)) { $status = 'NoGuests' } }
            catch { $status = 'GuestReadFailed'; Write-Verbose "Guests in $($entry.Id) could not be read: $($_.Exception.Message)" }
        }
        $by = @()
        # Policies that would cover the principal but leave out some of its users through an excluded role they hold.
        $roleGap = @{}
        $readError = ''
        if (-not $status) {
            $others = @($Policies | Where-Object { -not [object]::ReferenceEquals($_, $entry.Policy) })
            $by = @(foreach ($candidate in $others) {
                    try {
                        if (Test-CAInvPolicyCoversPrincipal -Policy $candidate -Id $entry.Id -Type $entry.Type -Broad:($broadSet -contains $candidate) -Membership $Membership -RoleGap $roleGap) { $candidate }
                    }
                    catch {
                        if (-not (Test-CAInvPolicyExcludesRoles -Policy $candidate)) { throw }
                        $readError = $_.Exception.Message
                    }
                })
            if ($by.Count -gt 0) { $status = 'Compensated' }
        }
        if (-not $status -and $AdminRoleIds.Count -gt 0 -and $entry.Type -ne 'Role') {
            $perRole = @(foreach ($roleId in $AdminRoleIds) {
                    , @(foreach ($candidate in $others) {
                            try {
                                if (Test-CAInvPolicyCoversRoleFor -Policy $candidate -RoleId $roleId -Id $entry.Id -Type $entry.Type -Membership $Membership -RoleGap $roleGap) { $candidate }
                            }
                            catch {
                                if (-not (Test-CAInvPolicyExcludesRoles -Policy $candidate)) { throw }
                                $readError = $_.Exception.Message
                            }
                        })
                })
            if (@($perRole | Where-Object { $_.Count -eq 0 }).Count -eq 0) {
                $status = 'AdminCovered'
                $by = @($perRole | ForEach-Object { $_ } | Select-Object -Unique)
            }
        }
        if (-not $status -and $readError) { $status = 'RoleReadFailed'; Write-Verbose "Role holders for $($entry.Id) could not be read: $readError" }
        if (-not $status) { $status = if ($entry.Type -in @('User', 'Group') -and $emergency.Count -eq 0) { 'Unknown' } else { 'Uncovered' } }
        [pscustomobject]@{ Policy = $entry.Policy; Id = $entry.Id; Type = $entry.Type; Status = $status; CompensatedBy = $by; RoleGap = $(if ($status -in @('Uncovered', 'Unknown')) { $roleGap } else { @{} }); Detail = '' }
    })

    $gapIds = @($items | ForEach-Object { $_.RoleGap.Values } | ForEach-Object { $_ })
    $names = Resolve-CAInvName -Id @(@($items | Where-Object Type -ne 'Role' | ForEach-Object Id) + $gapIds) -Max 50
    $roleNames = if (@($items | Where-Object Type -eq 'Role').Count -gt 0) { Get-CAInvRoleName -Id @($items | Where-Object Type -eq 'Role' | ForEach-Object Id) } else { @{} }
    foreach ($item in $items) {
        $item | Add-Member -NotePropertyName Name -NotePropertyValue $(if ($item.Type -eq 'Role') { $roleNames[$item.Id] } else { $names[$item.Id] })
        $item.Detail = @(foreach ($policyName in @($item.RoleGap.Keys | Sort-Object)) {
                $holders = @($item.RoleGap[$policyName] | ForEach-Object { $names[$_] } | Sort-Object)
                "'$policyName' excludes a role that $(Format-CAInvNameList $holders) actively $(if ($holders.Count -eq 1) { 'holds' } else { 'hold' })"
            }) -join '; '
    }
    $rows = @(foreach ($item in $items) {
            [pscustomobject][ordered]@{
                Principal        = $item.Name
                Type             = $item.Type
                'Excluded from'  = [string]$item.Policy.displayName
                'Compensated by' = switch ($item.Status) {
                    'Emergency' { 'Not needed: emergency account' }
                    'EmergencyGroup' { 'Not needed: only emergency accounts' }
                    'SyncRole' { 'Allowed: Directory Synchronization Accounts (Microsoft template exclusion)' }
                    'Compensated' { @($item.CompensatedBy | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique) -join ', ' }
                    'AdminCovered' { 'Covered for admins by ' + (@($item.CompensatedBy | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique) -join ', ') }
                    'NoGuests' { if ($item.Type -eq 'Group') { 'No guests in this group' } else { 'Not a guest or external user' } }
                    'GuestReadFailed' { 'Could not read whether it holds guests or external users' }
                    'RoleReadFailed' { 'Could not read who actively holds the roles another policy excludes' }
                    'DeletedGroup' { 'Group no longer exists, excludes nobody (see MP.CA.Inv.Foundation-05)' }
                    'GroupReadFailed' { 'Could not read whether the group still exists' }
                    default { if ($item.Detail) { "No other policy covers it: $($item.Detail)" } else { 'No other policy covers it' } }
                }
            }
        })

    $uncovered = @($items | Where-Object Status -eq 'Uncovered')
    $unknown = @($items | Where-Object Status -eq 'Unknown')
    $unread = @($items | Where-Object Status -eq 'GuestReadFailed')
    $unreadText = if ($unread.Count -gt 0) { "For $(Format-CAInvCount $unread.Count 'excluded user or group' 'excluded users or groups') it could not be read whether $(if ($unread.Count -eq 1) { 'it holds' } else { 'they hold' }) guests or external users: $(Format-CAInvExclusionList $unread)." } else { '' }
    $roleUnread = @($items | Where-Object Status -eq 'RoleReadFailed')
    if ($roleUnread.Count -gt 0) {
        $unread = @($unread) + $roleUnread
        $unreadText = @($unreadText, "For $(Format-CAInvCount $roleUnread.Count 'excluded user, group or role' 'excluded users, groups or roles') it could not be read who actively holds the roles that the other policies exclude, so it is not known whether they cover $(if ($roleUnread.Count -eq 1) { 'it' } else { 'them' }): $(Format-CAInvExclusionList $roleUnread)." | Where-Object { $_ }) -join ' '
    }
    $groupUnread = @($items | Where-Object Status -eq 'GroupReadFailed')
    if ($groupUnread.Count -gt 0) {
        $unread = @($unread) + $groupUnread
        $unreadText = @($unreadText, "For $(Format-CAInvCount $groupUnread.Count 'excluded group') it could not be read whether $(if ($groupUnread.Count -eq 1) { 'it still exists' } else { 'they still exist' }): $(Format-CAInvExclusionList $groupUnread)." | Where-Object { $_ }) -join ' '
    }
    $summary = ''
    $verdict = 'Passed'
    if ($uncovered.Count -gt 0) {
        $verdict = 'Failed'
        $summary = "$(Format-CAInvCount $uncovered.Count 'excluded user, group or role' 'excluded users, groups or roles') $(if ($uncovered.Count -eq 1) { 'is' } else { 'are' }) not an emergency account and no other policy that meets this check covers $(if ($uncovered.Count -eq 1) { 'it' } else { 'them' }): $(Format-CAInvExclusionList $uncovered)."
        if ($unknown.Count -gt 0) { $summary += " $(Format-CAInvCount $unknown.Count 'excluded user or group' 'excluded users or groups') could not be told apart from an emergency account or emergency group, because no emergency accounts are configured: $(Format-CAInvExclusionList $unknown). Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." }
        if ($unreadText) { $summary += " $unreadText" }
    }
    elseif ($unknown.Count -gt 0 -or $unread.Count -gt 0) {
        $verdict = 'Investigate'
        $summary = @($(if ($unknown.Count -gt 0) { "$(Format-CAInvCount $unknown.Count 'excluded user or group' 'excluded users or groups') $(if ($unknown.Count -eq 1) { 'is' } else { 'are' }) not covered by another policy that meets this check: $(Format-CAInvExclusionList $unknown). No emergency accounts are configured, so it cannot be told whether $(if ($unknown.Count -eq 1) { 'this is an emergency account or a group of emergency accounts' } else { 'these are emergency accounts or groups of emergency accounts' }). Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." }), $unreadText | Where-Object { $_ }) -join ' '
    }
    $deleted = @($items | Where-Object Status -eq 'DeletedGroup')
    $kept = $items.Count - $deleted.Count
    $note = if ($verdict -ne 'Passed') { '' } else {
        @($(if ($kept -gt 0) { " $(Format-CAInvCount $kept 'exclusion') $(if ($kept -eq 1) { 'is allowed or' } else { 'are allowed or' }) covered by another policy that meets this check." }),
            $(if ($deleted.Count -gt 0) { " $(Format-CAInvCount $deleted.Count 'excluded group') no longer $(if ($deleted.Count -eq 1) { 'exists' } else { 'exist' }) and $(if ($deleted.Count -eq 1) { 'excludes' } else { 'exclude' }) nobody (see MP.CA.Inv.Foundation-05)." }) | Where-Object { $_ }) -join ''
    }
    [pscustomobject]@{ Verdict = $verdict; Rows = $rows; Summary = $summary; Note = $note; Expected = $expected; Items = $items; EmergencyConfigured = $emergency.Count -gt 0 }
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

function Format-CAInvExclusionList {
    # "Name (group, excluded from 'Policy')" for the first three items, then how many more.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()] [object[]] $Items)
    $text = @($Items | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Type.ToLower()), excluded from '$($_.Policy.displayName)'$(if ($_.Detail) { "; $($_.Detail)" }))" }) -join '; '
    if ($Items.Count -gt 3) { $text += "; and $($Items.Count - 3) more" }
    $text
}

function Complete-CAInvExclusionGap {
    <#
    .SYNOPSIS
    Completes a check as Failed or Investigate from a Get-CAInvExclusionCoverage result that did not pass.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Coverage,
        [Parameter(Mandatory)] [string] $Lead,
        [AllowNull()] [object[]] $AffectedObjects
    )
    $summary = "$Lead $($Coverage.Summary)"
    $policies = @($AffectedObjects | Where-Object { $_ })
    if ($Coverage.Verdict -eq 'Investigate') {
        return Complete-CAInvTest -Investigate -Summary $summary -Table $Coverage.Rows -Expected $Coverage.Expected -AffectedObjects $policies -AffectedObjectType ConditionalAccess -Evidence $Coverage.Rows
    }
    Complete-CAInvTest -Passed $false -Summary $summary -Table $Coverage.Rows -Expected $Coverage.Expected -AffectedObjects $policies -AffectedObjectType ConditionalAccess -Evidence $Coverage.Rows
}
