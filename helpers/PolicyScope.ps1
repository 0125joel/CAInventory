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

function Test-CAInvPolicyCoversPrincipal {
    <#
    .SYNOPSIS
    True when the policy includes the excluded user, group or role and does not exclude it.
    .DESCRIPTION
    -Broad says the policy includes the whole population of the check (All users, or for a guest check every
    user of the guest type), so it covers any principal it does not exclude.
    A user is covered by its id or a group it is a transitive member of; it is excluded by its id or a group it
    is a transitive member of. Roles are not resolved for a user: an included role does not cover the user, and a
    policy that excludes a role cannot be proven to apply to the user, so it covers no user and no group. The
    Directory Synchronization Accounts role is the one exception: its holders are sync service accounts.
    A group or role is covered only by that same group or role.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [ValidateSet('User', 'Group', 'Role')] [string] $Type,
        [switch] $Broad,
        [hashtable] $Membership = @{}
    )
    $excludeGroups = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })
    $excludeRoles = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ -and $_ -ne 'd29b2b05-8046-44ba-8758-1e26182fcf32' })
    if ($Type -ne 'Role' -and $excludeRoles.Count -gt 0) { return $false }
    switch ($Type) {
        'User' {
            if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeUsers' -Default @()) -contains $Id) { return $false }
            foreach ($groupId in $excludeGroups) {
                if ($Id -in @(Get-CAInvMemberIds -GroupId $groupId -Membership $Membership)) { return $false }
            }
            return [bool]$Broad -or (Test-CAInvPolicyIncludesUser -Policy $Policy -UserId $Id -Membership $Membership -IgnoreRoles)
        }
        'Group' {
            if ($excludeGroups -contains $Id) { return $false }
            return [bool]$Broad -or @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @()) -contains $Id
        }
        'Role' {
            if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @()) -contains $Id) { return $false }
            return [bool]$Broad -or @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @()) -contains $Id
        }
    }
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
    Roles of users are not resolved, so a policy that also excludes a role outside -AdminRoleIds (other than
    Directory Synchronization Accounts) cannot be proven to apply to the principal and does not count.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $RoleId,
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [ValidateSet('User', 'Group')] [string] $Type,
        [string[]] $AdminRoleIds = @(),
        [hashtable] $Membership = @{}
    )
    if (-not (Test-CAInvPolicyIncludesRoles -Policy $Policy -RoleTemplateIds @($RoleId))) { return $false }
    $otherRoles = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object {
            $_ -and $_ -ne 'd29b2b05-8046-44ba-8758-1e26182fcf32' -and $_ -notin $AdminRoleIds -and $_ -ne $RoleId
        })
    if ($otherRoles.Count -gt 0) { return $false }
    $excludeGroups = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })
    if ($Type -eq 'Group') { return $excludeGroups -notcontains $Id }
    if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeUsers' -Default @()) -contains $Id) { return $false }
    foreach ($groupId in $excludeGroups) {
        if ($Id -in @(Get-CAInvMemberIds -GroupId $groupId -Membership $Membership)) { return $false }
    }
    $true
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
    Without configured emergency accounts an excluded user cannot be told apart from one, so an uncovered user
    is Investigate; an uncovered group or role is Failed either way.
    'GuestsOrExternalUsers' in excludeUsers is guest-type scope, not a principal, and is left to the check.
    -AdminRoleIds is for checks that measure only these roles: an excluded user or group is then also covered
    when, for every role, another policy includes the role and excludes neither the role nor the principal.
    -GuestsOnly is for checks that measure guests: an excluded user who is not a guest or external user, or a
    group without one, does not matter. When that cannot be read, the principal is Investigate.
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
    $expected = 'Every user, group or role excluded from an all-users policy that meets this check is a configured emergency account (or a group of only emergency accounts), the Directory Synchronization Accounts role, or is included, and not excluded, by another enabled policy that meets the same check.'
    if ($excluded.Count -eq 0) {
        return [pscustomobject]@{ Verdict = 'Passed'; Rows = @(); Summary = ''; Note = ''; Expected = $expected; Items = @(); EmergencyConfigured = $false }
    }

    $syncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    $needsEmergency = @($excluded | Where-Object { -not ($_.Type -eq 'Role' -and $_.Id -eq $syncRole) }).Count -gt 0
    $emergency = if (-not $needsEmergency) { @() } else { @(Read-CAInvEmergencyAccount | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default '') } | Where-Object { $_ }) }
    $items = @(foreach ($entry in $excluded) {
        $status = $null
        if ($entry.Type -eq 'Role' -and $entry.Id -eq $syncRole) { $status = 'SyncRole' }
        elseif ($emergency.Count -gt 0) {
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
        if (-not $status) {
            $by = @($Policies | Where-Object {
                    -not [object]::ReferenceEquals($_, $entry.Policy) -and
                    (Test-CAInvPolicyCoversPrincipal -Policy $_ -Id $entry.Id -Type $entry.Type -Broad:($broadSet -contains $_) -Membership $Membership)
                })
            if ($by.Count -gt 0) { $status = 'Compensated' }
        }
        if (-not $status -and $AdminRoleIds.Count -gt 0 -and $entry.Type -ne 'Role') {
            $others = @($Policies | Where-Object { -not [object]::ReferenceEquals($_, $entry.Policy) })
            $perRole = @(foreach ($roleId in $AdminRoleIds) {
                    , @($others | Where-Object { Test-CAInvPolicyCoversRoleFor -Policy $_ -RoleId $roleId -Id $entry.Id -Type $entry.Type -AdminRoleIds $AdminRoleIds -Membership $Membership })
                })
            if (@($perRole | Where-Object { $_.Count -eq 0 }).Count -eq 0) {
                $status = 'AdminCovered'
                $by = @($perRole | ForEach-Object { $_ } | Select-Object -Unique)
            }
        }
        if (-not $status) { $status = if ($entry.Type -eq 'User' -and $emergency.Count -eq 0) { 'Unknown' } else { 'Uncovered' } }
        [pscustomobject]@{ Policy = $entry.Policy; Id = $entry.Id; Type = $entry.Type; Status = $status; CompensatedBy = $by }
    })

    $names = Resolve-CAInvName -Id @($items | Where-Object Type -ne 'Role' | ForEach-Object Id) -Max 50
    $roleNames = if (@($items | Where-Object Type -eq 'Role').Count -gt 0) { Get-CAInvRoleName -Id @($items | Where-Object Type -eq 'Role' | ForEach-Object Id) } else { @{} }
    foreach ($item in $items) {
        $item | Add-Member -NotePropertyName Name -NotePropertyValue $(if ($item.Type -eq 'Role') { $roleNames[$item.Id] } else { $names[$item.Id] })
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
                    default { 'No other policy covers it' }
                }
            }
        })

    $uncovered = @($items | Where-Object Status -eq 'Uncovered')
    $unknown = @($items | Where-Object Status -eq 'Unknown')
    $unread = @($items | Where-Object Status -eq 'GuestReadFailed')
    $unreadText = if ($unread.Count -gt 0) { "For $(Format-CAInvCount $unread.Count 'excluded user or group' 'excluded users or groups') it could not be read whether $(if ($unread.Count -eq 1) { 'it holds' } else { 'they hold' }) guests or external users: $(Format-CAInvExclusionList $unread)." } else { '' }
    $summary = ''
    $verdict = 'Passed'
    if ($uncovered.Count -gt 0) {
        $verdict = 'Failed'
        $summary = "$(Format-CAInvCount $uncovered.Count 'excluded user, group or role' 'excluded users, groups or roles') $(if ($uncovered.Count -eq 1) { 'is' } else { 'are' }) not an emergency account and no other policy that meets this check covers $(if ($uncovered.Count -eq 1) { 'it' } else { 'them' }): $(Format-CAInvExclusionList $uncovered)."
        if ($unknown.Count -gt 0) { $summary += " $(Format-CAInvCount $unknown.Count 'excluded user') could not be told apart from an emergency account, because no emergency accounts are configured." }
        if ($unreadText) { $summary += " $unreadText" }
    }
    elseif ($unknown.Count -gt 0 -or $unread.Count -gt 0) {
        $verdict = 'Investigate'
        $summary = @($(if ($unknown.Count -gt 0) { "$(Format-CAInvCount $unknown.Count 'excluded user') $(if ($unknown.Count -eq 1) { 'is' } else { 'are' }) not covered by another policy that meets this check: $(Format-CAInvExclusionList $unknown). No emergency accounts are configured, so it cannot be told whether $(if ($unknown.Count -eq 1) { 'this is an emergency account' } else { 'these are emergency accounts' }). Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." }), $unreadText | Where-Object { $_ }) -join ' '
    }
    $note = if ($verdict -eq 'Passed') { " $(Format-CAInvCount $items.Count 'exclusion') $(if ($items.Count -eq 1) { 'is allowed or' } else { 'are allowed or' }) covered by another policy that meets this check." } else { '' }
    [pscustomobject]@{ Verdict = $verdict; Rows = $rows; Summary = $summary; Note = $note; Expected = $expected; Items = $items; EmergencyConfigured = $emergency.Count -gt 0 }
}

function Format-CAInvExclusionList {
    # "Name (group, excluded from 'Policy')" for the first three items, then how many more.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()] [object[]] $Items)
    $text = @($Items | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Type.ToLower()), excluded from '$($_.Policy.displayName)')" }) -join '; '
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
