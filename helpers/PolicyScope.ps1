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
    emergency account that holds Global Administrator.
    -Membership maps group ids to transitive member ids (Read-CAInvIdentityMembership); a missing group is read.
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
    if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ }).Count -gt 0) { return $true }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ })) {
        if (-not $Membership.ContainsKey($groupId)) {
            $Membership[$groupId] = @((Read-CAInvIdentityMembership -GroupIds @($groupId))[$groupId])
        }
        if ($UserId -in @($Membership[$groupId])) { return $true }
    }
    return $false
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
