function ConvertTo-CAInvRole {
    # A role definition of Microsoft Graph as the object that Get-CAInvRoleCatalog returns. A built-in role has the same id and template id.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Definition, [string] $Id)
    if (-not $Id) { $Id = [string](Get-CAInvProperty -InputObject $Definition -Path 'id' -Default '') }
    $privileged = Get-CAInvProperty -InputObject $Definition -Path 'isPrivileged' -Default $null
    [pscustomobject]@{
        Id           = $Id
        Name         = [string](Get-CAInvProperty -InputObject $Definition -Path 'displayName' -Default $Id)
        IsBuiltIn    = [bool](Get-CAInvProperty -InputObject $Definition -Path 'isBuiltIn' -Default $false)
        IsPrivileged = $(if ($privileged -is [bool]) { $privileged } else { $null })
        IsEnabled    = [bool](Get-CAInvProperty -InputObject $Definition -Path 'isEnabled' -Default $true)
        Actions      = @(foreach ($permission in @(Get-CAInvProperty -InputObject $Definition -Path 'rolePermissions' -Default @())) {
                Get-CAInvProperty -InputObject $permission -Path 'allowedResourceActions' -Default @() })
    }
}

function Get-CAInvHeldRoleId {
    # Ids of the roles that a user or group actively holds, on any scope. A principal of an unknown type counts as one.
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    Write-CAInvTrace 'helper Get-CAInvHeldRoleId'
    $instances = Read-CAInvRoleInstance
    $notUser = @('#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity', '#microsoft.graph.agentIdentityBlueprintPrincipal', '#microsoft.graph.agentUser')
    foreach ($roleId in @($instances.ByRole.Keys)) {
        $people = @($instances.ByRole[$roleId] | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'principal.@odata.type' -Default '') -notin $notUser })
        if ($roleId -and $people.Count -gt 0) { [string]$roleId }
    }
}

function Get-CAInvRoleCatalog {
    <#
    .SYNOPSIS
    The directory role definitions of the tenant, built-in and custom, with whether each is privileged and what it may do.
    .DESCRIPTION
    Reads roleManagement/directory/roleDefinitions from beta, which alone has isPrivileged, once per run (run store
    RoleHolders, key __catalog; a failed read is kept). A role that a user or group holds but that the list leaves out is
    read with Read-CAInvUnlistedRoleDefinition.
    .OUTPUTS
    Roles (id -> Id, Name, IsBuiltIn, IsPrivileged as $true, $false or $null when unknown, IsEnabled, Actions), Error
    (text or '') and Unlisted (ids of held roles whose definition could not be read). Callers treat it as read-only.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvRoleCatalog'
    $store = Get-CAInvRunStore -Name RoleHolders
    if ($store.ContainsKey('__catalog')) { return $store['__catalog'] }
    $roles = @{}
    $unlisted = [System.Collections.Generic.List[string]]::new()
    $failure = ''
    try {
        foreach ($definition in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions' -ApiVersion beta)) {
            if (-not $definition) { continue }
            $role = ConvertTo-CAInvRole -Definition $definition
            $roles[$role.Id] = $role
        }
        # A tenant always has built-in roles, so an empty list is a read that failed.
        if ($roles.Count -eq 0) { throw 'Microsoft Graph returned no role definitions.' }
    }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        $failure = [string]$_.Exception.Message
    }
    if (-not $failure) {
        foreach ($roleId in @(Get-CAInvHeldRoleId)) {
            if ($roles.ContainsKey($roleId)) { continue }
            try { $roles[$roleId] = ConvertTo-CAInvRole -Definition (Read-CAInvUnlistedRoleDefinition -Id $roleId) -Id $roleId }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                Write-Verbose "Role definition $roleId could not be read: $($_.Exception.Message)"
                $unlisted.Add($roleId)
            }
        }
    }
    $store['__catalog'] = [pscustomobject]@{ Roles = $roles; Error = $failure; Unlisted = @($unlisted | Sort-Object) }
    $store['__catalog']
}

function Get-CAInvPolicyRoleKind {
    <#
    .SYNOPSIS
    Whether Conditional Access applies a policy to a directory role: BuiltIn, Custom, Gone or Unknown.
    .DESCRIPTION
    Learn (concept-conditional-access-users-groups): only built-in directory roles are supported. A policy that includes or
    excludes a custom role reaches nobody through it. The roles of config/admin-roles.json and Directory Synchronization
    Accounts are known to be built in; for any other role the definitions are read (Get-CAInvRoleCatalog). Unknown means
    that they, or the definition of this role, could not be read. A role that the list leaves out (a deprecated one) is read
    by its id, once per run; Gone means that Graph returns 404 for it. Custom and Gone include and exclude nobody.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $RoleId)
    $builtIn = @((Read-CAInvConfig -Name 'admin-roles').phishingResistantRoleTemplateIds.ids.PSObject.Properties.Value) + 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    if ($RoleId -in $builtIn) { return 'BuiltIn' }
    $catalog = try { Get-CAInvRoleCatalog }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            [pscustomobject]@{ Roles = @{}; Error = [string]$_.Exception.Message; Unlisted = @() }
        }
    if ($catalog.Roles.ContainsKey($RoleId)) { return $(if ($catalog.Roles[$RoleId].IsBuiltIn) { 'BuiltIn' } else { 'Custom' }) }
    if ($catalog.Error -or $RoleId -in $catalog.Unlisted) { return 'Unknown' }
    $store = Get-CAInvRunStore -Name RoleHolders
    $key = "__kind|$RoleId"
    if (-not $store.ContainsKey($key)) {
        $store[$key] = try {
            $builtInFlag = Get-CAInvProperty -InputObject @(Read-CAInvGraph -Uri "roleManagement/directory/roleDefinitions/$RoleId" -ApiVersion beta)[0] -Path 'isBuiltIn' -Default $null
            if ($builtInFlag -isnot [bool]) { 'Unknown' } elseif ($builtInFlag) { 'BuiltIn' } else { 'Custom' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if (Test-CAInvGraphNotFound $_) { 'Gone' } else { 'Unknown' }
        }
    }
    $store[$key]
}

function Get-CAInvPolicyRoleHolder {
    <#
    .SYNOPSIS
    The users that a role in a Conditional Access policy reaches.
    .DESCRIPTION
    The active holders on the whole tenant (Get-CAInvRoleHolderIds), and nobody for a custom role (Get-CAInvPolicyRoleKind).
    Every check that turns a role of a policy into users goes through here.
    .OUTPUTS
    A hashtable with Set (user ids, $null when the holders could not be read), Error (text or ''), Doubt ($true when it is
    not known whether the role is custom: the policy may or may not reach the users in Set, and nobody else) and Ignored
    (the holders of a custom role, whom the policy does not reach through it; empty when they could not be read).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $RoleId)
    $holders = $null
    $failure = ''
    $none = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try { $holders = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-CAInvRoleHolderIds -RoleId $RoleId), [System.StringComparer]::OrdinalIgnoreCase) }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        $failure = [string]$_.Exception.Message
    }
    # A role that nobody holds reaches nobody, whatever its kind.
    $kind = if (-not $failure -and $holders.Count -eq 0) { 'BuiltIn' } else { Get-CAInvPolicyRoleKind -RoleId $RoleId }
    if ($kind -in 'Custom', 'Gone') { return @{ Set = $none; Error = ''; Doubt = $false; Ignored = $(if ($failure) { , $none } else { , $holders }) } }
    @{ Set = $holders; Error = $failure; Doubt = $kind -eq 'Unknown'; Ignored = $none }
}

function Get-CAInvPolicyReachesNobody {
    <#
    .SYNOPSIS
    Whether a policy applies to no user at all, judged by what it includes and excludes: Yes, No or Unknown.
    .DESCRIPTION
    Learn (concept-conditional-access-users-groups): None means that no users are selected, custom roles are not supported
    (Get-CAInvPolicyRoleKind), and the exclude action overrides the include action. So a policy reaches nobody when
    everything it includes is None, a custom or deleted role, or something that it also excludes. Unknown means that a role
    definition that decides this could not be read. The members of groups and roles are not read: a policy for an empty
    group gives No. A policy for workload or agent identities reaches no user, so it gives Yes.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Policy)
    $users = Get-CAInvProperty -InputObject $Policy -Path 'conditions.users' -Default $null
    if (-not $users) { throw "Policy '$(Get-CAInvProperty -InputObject $Policy -Path 'displayName' -Default '')' has no user conditions, so it is not known whom it applies to." }
    $left = @{}
    foreach ($kind in 'Users', 'Groups', 'Roles') {
        $excluded = @(Get-CAInvScopeValue -Users $users -Name "exclude$kind")
        $left[$kind] = @(Get-CAInvScopeValue -Users $users -Name "include$kind" | Where-Object { $_ -ne 'None' -and $_ -notin $excluded })
    }
    if ($left.Users.Count -gt 0 -or $left.Groups.Count -gt 0) { return 'No' }
    $types = @{}
    foreach ($side in 'include', 'exclude') {
        $types[$side] = @(([string](Get-CAInvProperty -InputObject $users -Path "$($side)GuestsOrExternalUsers.guestOrExternalUserTypes" -Default '')) -split ',' |
                ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
    }
    $allTenants = [string](Get-CAInvProperty -InputObject $users -Path 'excludeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all') -in 'all', ''
    $allGuestsOut = 'GuestsOrExternalUsers' -in @(Get-CAInvScopeValue -Users $users -Name 'excludeUsers')
    $guests = @($types.include | Where-Object { -not $allGuestsOut -and -not ($_ -in $types.exclude -and ($allTenants -or $_ -eq 'internalGuest')) })
    if ($guests.Count -gt 0) { return 'No' }
    $kinds = @($left.Roles | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId $_ })
    if ($kinds -contains 'BuiltIn') { 'No' } elseif ($kinds -contains 'Unknown') { 'Unknown' } else { 'Yes' }
}

function Get-CAInvScopedRoleHolder {
    <#
    .SYNOPSIS
    The enabled users that actively hold one of the roles in -RoleMap (role id -> name) on any scope, with their roles.
    .DESCRIPTION
    As Get-CAInvRoleHolderUser, but an assignment on the whole tenant, an administrative unit or one application counts.
    .OUTPUTS
    Users (Get-CAInvCoverageUser objects), Roles (user id -> 'Role A, Role B (administrative unit)', with
    ' (limited scope)' for another scope than the tenant or an administrative unit) and Unread (names of the roles whose
    holders could not all be read; the holders that could be read stay in Users).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.IDictionary] $RoleMap)
    Write-CAInvTrace 'helper Get-CAInvScopedRoleHolder'
    $instances = Read-CAInvRoleInstance
    $held = @{}
    $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($roleId in @($RoleMap.Keys)) {
        $name = [string]$RoleMap[$roleId]
        if ($instances.Error) { $unread.Add($name); continue }
        foreach ($instance in @($instances.ByRole[[string]$roleId])) {
            if (-not $instance) { continue }
            $scope = [string](Get-CAInvProperty -InputObject $instance -Path 'directoryScopeId' -Default '')
            $label = $name + $(if ($scope -eq '/') { '' } elseif ($scope -like '/administrativeUnits/*') { ' (administrative unit)' } else { ' (limited scope)' })
            try {
                foreach ($id in @(Get-CAInvRoleInstanceMember -Instance $instance -RoleId ([string]$roleId) | Where-Object { $_ })) {
                    if (-not $held.ContainsKey($id)) { $held[$id] = [System.Collections.Generic.List[string]]::new() }
                    $held[$id].Add($label)
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                Write-Verbose "Holders of $name could not be read: $($_.Exception.Message)"
                $unread.Add($name)
            }
        }
    }
    $users = if ($held.Count -gt 0) { @(Get-CAInvCoverageUser -Id @($held.Keys)) } else { @() }
    $roles = @{}
    foreach ($user in $users) { $roles[[string]$user.id] = @($held[[string]$user.id] | Sort-Object -Unique) -join ', ' }
    [pscustomobject]@{ Users = $users; Roles = $roles; Unread = @($unread | Sort-Object -Unique) }
}

function Get-CAInvAdministrator {
    <#
    .SYNOPSIS
    The enabled users that actively hold an administrator role, on any scope, and those that hold another role.
    .DESCRIPTION
    Administrator roles are the roles of config/admin-roles.json (phishingResistantRoleTemplateIds) and every enabled role
    that Microsoft Graph labels as privileged, custom roles included. Holders come from Get-CAInvScopedRoleHolder.
    .OUTPUTS
    Users, Roles and Unread as Get-CAInvScopedRoleHolder; Other (the same shape, for holders of all other roles who are not
    in Users). Unread also holds 'the privileged label of the roles' when the role definitions could not be read, and the held roles whose label is unknown.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvAdministrator'
    $listed = Get-CAInvProperty -InputObject (Read-CAInvConfig -Name 'admin-roles') -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
    $properties = @(if ($listed) { $listed.PSObject.Properties })
    if ($properties.Count -eq 0) { throw 'The administrator roles in config/admin-roles.json could not be read.' }
    $catalog = Get-CAInvRoleCatalog
    $roleMap = [ordered]@{}
    foreach ($property in $properties) {
        $id = [string]$property.Value
        $roleMap[$id] = if ($catalog.Roles.ContainsKey($id)) { $catalog.Roles[$id].Name } else { [string]$property.Name }
    }
    $known = @($roleMap.Keys)
    foreach ($role in @($catalog.Roles.Values)) { if ($role.IsEnabled -and $role.IsPrivileged -eq $true) { $roleMap[$role.Id] = $role.Name } }

    $heldIds = @(Get-CAInvHeldRoleId)
    $otherIds = @($heldIds | Where-Object { -not $roleMap.Contains($_) })
    $unnamed = @($otherIds | Where-Object { -not $catalog.Roles.ContainsKey($_) })
    $names = if ($unnamed.Count -gt 0) { Get-CAInvRoleName -Id $unnamed } else { @{} }
    $otherMap = [ordered]@{}
    foreach ($id in $otherIds) { $otherMap[$id] = if ($catalog.Roles.ContainsKey($id)) { $catalog.Roles[$id].Name } else { [string]$names[$id] } }

    $main = Get-CAInvScopedRoleHolder -RoleMap $roleMap
    $other = Get-CAInvScopedRoleHolder -RoleMap $otherMap
    $otherUsers = @($other.Users | Where-Object { -not $main.Roles.ContainsKey([string]$_.id) })
    $otherRoles = @{}
    foreach ($user in $otherUsers) { $otherRoles[[string]$user.id] = $other.Roles[[string]$user.id] }

    $unread = @(
        $main.Unread
        if ($catalog.Error) { 'the privileged label of the roles' }
        $catalog.Unlisted
        foreach ($id in $heldIds) { if ($id -notin $known -and $catalog.Roles.ContainsKey($id) -and $null -eq $catalog.Roles[$id].IsPrivileged) { $catalog.Roles[$id].Name } }
    ) | Where-Object { $_ } | Sort-Object -Unique
    [pscustomobject]@{
        Users        = $main.Users
        Roles        = $main.Roles
        Unread       = @($unread)
        Other        = [pscustomobject]@{ Users = $otherUsers; Roles = $otherRoles; Unread = $other.Unread }
    }
}
