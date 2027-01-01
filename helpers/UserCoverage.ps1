function Get-CAInvUserGuestType {
    <#
    .SYNOPSIS
    The guest or external user type of a user object, as Conditional Access names it, or '' for a member.
    .DESCRIPTION
    A user is external when its user principal name holds #EXT#, it has an externalUserState or it was created by
    an invitation (creationType Invitation). External with userType Guest is a B2B collaboration guest, external
    with userType Member a B2B collaboration member, and userType Guest without those marks a local guest.
    B2B direct connect, service provider and other external users have no user object in the tenant.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $User)
    if ($null -eq $User) { return '' }
    $external = [string]$User.userPrincipalName -like '*#EXT#*' -or -not [string]::IsNullOrEmpty([string]$User.externalUserState) -or
        [string]$User.creationType -eq 'Invitation'
    $guest = [string]$User.userType -eq 'Guest'
    if ($guest -and $external) { return 'b2bCollaborationGuest' }
    if ($guest) { return 'internalGuest' }
    if ($external) { return 'b2bCollaborationMember' }
    ''
}

function Get-CAInvCoverageUser {
    <#
    .SYNOPSIS
    The enabled users a coverage check is about, from the users read of this run (Read-CAInvDirectoryUser).
    .DESCRIPTION
    A disabled account cannot sign in, so it is left out. -Id limits the users to these ids (for example the
    holders of a role); an id that is no user object (a device or service principal in a group) drops out.
    -GuestType limits them to users of these guest types (Get-CAInvUserGuestType). The user account of an agent is left
    out: a policy for all users does not include it and a group does not bring it into scope (Learn, policy-agent-user).
    #>
    [CmdletBinding()]
    param([string[]] $Id, [string[]] $GuestType = @(), [switch] $IncludeBlocked)
    Write-CAInvTrace 'helper Get-CAInvCoverageUser'
    $agentUsers = Get-CAInvAgentUserId
    $users = @(Read-CAInvDirectoryUser | Where-Object { $_ -and ($IncludeBlocked -or $_.accountEnabled -eq $true) -and $_.id -and
        -not $agentUsers.Contains([string]$_.id) -and [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -ne '#microsoft.graph.agentUser' })
    if ($PSBoundParameters.ContainsKey('Id')) {
        $wanted = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Id | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
        $users = @($users | Where-Object { $wanted.Contains([string]$_.id) })
    }
    if ($GuestType.Count -gt 0) { $users = @($users | Where-Object { (Get-CAInvUserGuestType -User $_) -in $GuestType }) }
    $users
}

function Get-CAInvRoleHolderUser {
    <#
    .SYNOPSIS
    The enabled users that actively hold one of the roles in -RoleMap (template id -> name), with their roles.
    .DESCRIPTION
    Holders come from Get-CAInvRoleHolderIds (active assignments at tenant scope, groups expanded), once per role
    and run. Eligible assignments count only once activated, as Conditional Access sees them. -IncludeBlocked also
    returns a blocked account: it keeps its role and can be switched on again.
    .OUTPUTS
    Users (Get-CAInvCoverageUser objects), Roles (user id -> 'Role A, Role B') and Unread (names of the roles
    whose holders could not be read).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $RoleMap, [switch] $IncludeBlocked)
    Write-CAInvTrace 'helper Get-CAInvRoleHolderUser'
    $held = @{}
    $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($roleId in @($RoleMap.Keys)) {
        try {
            foreach ($id in @(Get-CAInvRoleHolderIds -RoleId ([string]$roleId))) {
                if (-not $held.ContainsKey($id)) { $held[$id] = [System.Collections.Generic.List[string]]::new() }
                $held[$id].Add([string]$RoleMap[$roleId])
            }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            Write-Verbose "Holders of $($RoleMap[$roleId]) could not be read: $($_.Exception.Message)"
            $unread.Add([string]$RoleMap[$roleId])
        }
    }
    $users = if ($held.Count -gt 0) { @(Get-CAInvCoverageUser -Id @($held.Keys) -IncludeBlocked:$IncludeBlocked) } else { @() }
    $roles = @{}
    foreach ($user in $users) { $roles[[string]$user.id] = @($held[[string]$user.id] | Sort-Object -Unique) -join ', ' }
    [pscustomobject]@{ Users = $users; Roles = $roles; Unread = @($unread | Sort-Object) }
}

function Get-CAInvScopeValue {
    # The values of a user condition list as strings, without empty entries.
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [object] $Users, [Parameter(Mandatory)] [string] $Name)
    @(Get-CAInvProperty -InputObject $Users -Path $Name -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
}

function ConvertTo-CAInvUserScope {
    <#
    .SYNOPSIS
    The user conditions of a policy as sets, with the members of its groups and the holders of its roles resolved.
    .DESCRIPTION
    Groups go into -Groups (id -> Set, Gone, Error) through Get-CAInvGroupMemberSet and roles into -Roles (id -> Set,
    Error, Doubt) through Get-CAInvPolicyRoleHolder, both read once per run. A read error is kept in the entry, so only
    the users it affects become unknown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [hashtable] $Groups,
        [Parameter(Mandatory)] [hashtable] $Roles
    )
    $users = Get-CAInvProperty -InputObject $Policy -Path 'conditions.users' -Default $null
    $includeUsers = @(Get-CAInvScopeValue -Users $users -Name 'includeUsers')
    $excludeUsers = @(Get-CAInvScopeValue -Users $users -Name 'excludeUsers')
    $includeGroups = @(Get-CAInvScopeValue -Users $users -Name 'includeGroups')
    $excludeGroups = @(Get-CAInvScopeValue -Users $users -Name 'excludeGroups')
    $includeRoles = @(Get-CAInvScopeValue -Users $users -Name 'includeRoles')
    $excludeRoles = @(Get-CAInvScopeValue -Users $users -Name 'excludeRoles')
    foreach ($groupId in @($includeGroups + $excludeGroups)) {
        if ($Groups.ContainsKey($groupId)) { continue }
        try {
            $members = Get-CAInvGroupMemberSet -GroupId $groupId
            $Groups[$groupId] = @{ Set = $members.Ids; Gone = $members.Gone; Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $Groups[$groupId] = @{ Set = $null; Gone = $false; Error = [string]$_.Exception.Message }
        }
    }
    foreach ($roleId in @($includeRoles + $excludeRoles)) {
        if ($Roles.ContainsKey($roleId)) { continue }
        $Roles[$roleId] = Get-CAInvPolicyRoleHolder -RoleId $roleId
    }
    $keywords = @('All', 'None', 'GuestsOrExternalUsers', 'AllAgentIdUsers')
    $guestPath = @{}
    foreach ($side in 'include', 'exclude') {
        $types = @(([string](Get-CAInvProperty -InputObject $users -Path "$($side)GuestsOrExternalUsers.guestOrExternalUserTypes" -Default '')) -split ',' |
                ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
        $kind = [string](Get-CAInvProperty -InputObject $users -Path "$($side)GuestsOrExternalUsers.externalTenants.membershipKind" -Default 'all')
        $guestPath[$side] = @{ Types = $types; AllTenants = $kind -in @('all', '') }
    }
    [pscustomobject]@{
        Policy            = $Policy
        Name              = [string](Get-CAInvProperty -InputObject $Policy -Path 'displayName' -Default '')
        IncludeAll        = $includeUsers -contains 'All'
        IncludeAllGuests  = $includeUsers -contains 'GuestsOrExternalUsers'
        IncludeUsers      = [System.Collections.Generic.HashSet[string]]::new([string[]]@($includeUsers | Where-Object { $_ -notin $keywords }), [System.StringComparer]::OrdinalIgnoreCase)
        IncludeGroups     = $includeGroups
        IncludeRoles      = $includeRoles
        OnlyRoles         = $includeRoles.Count -gt 0 -and $includeGroups.Count -eq 0 -and $guestPath['include'].Types.Count -eq 0 -and @($includeUsers | Where-Object { $_ -ne 'None' }).Count -eq 0
        IncludeTypes      = $guestPath['include'].Types
        IncludeAllTenants = $guestPath['include'].AllTenants
        ExcludeAllGuests  = $excludeUsers -contains 'GuestsOrExternalUsers'
        ExcludeUsers      = [System.Collections.Generic.HashSet[string]]::new([string[]]@($excludeUsers | Where-Object { $_ -notin $keywords }), [System.StringComparer]::OrdinalIgnoreCase)
        ExcludeGroups     = $excludeGroups
        ExcludeRoles      = $excludeRoles
        ExcludeTypes      = $guestPath['exclude'].Types
        ExcludeAllTenants = $guestPath['exclude'].AllTenants
    }
}

function Get-CAInvEligibleRoleState {
    <#
    .SYNOPSIS
    Per user with an eligible role, the sets of roles that the user can have active, for the policies of a protected action.
    .DESCRIPTION
    Shared rule for the roles of a policy: a user who is eligible for a role that a policy names (includeRoles or excludeRoles)
    has the role only after activation, so each set of activated roles is one state of the user. Roles that the same policies
    name in the same way count once. Holders is Get-CAInvProtectedActionHolder's result (Eligible, Acting, RoleIds).
    .OUTPUTS
    A hashtable: user id -> array of role sets (each an array of role ids). Empty when there are no eligible holders.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Holders,
        [Parameter(Mandatory)] [object] $Set
    )
    Write-CAInvTrace 'helper Get-CAInvEligibleRoleState'
    $states = @{}
    $eligible = Get-CAInvProperty -InputObject $Holders -Path 'Eligible' -Default $null
    if (-not $eligible) { return $states }
    $acting = Get-CAInvProperty -InputObject $Holders -Path 'Acting' -Default $null
    $roleIds = @(Get-CAInvProperty -InputObject $Holders -Path 'RoleIds' -Default @())
    $included = @{}
    $excluded = @{}
    for ($i = 0; $i -lt @($Set).Count; $i++) {
        foreach ($role in @(Get-CAInvProperty -InputObject $Set[$i] -Path 'conditions.users.includeRoles' -Default @())) { $included[[string]$role] += @($i) }
        foreach ($role in @(Get-CAInvProperty -InputObject $Set[$i] -Path 'conditions.users.excludeRoles' -Default @())) { $excluded[[string]$role] += @($i) }
    }
    foreach ($userId in @($eligible.Keys)) {
        $named = @($eligible[$userId] | Where-Object { $included.ContainsKey([string]$_) -or $excluded.ContainsKey([string]$_) } | Sort-Object -Unique)
        # One role per signature: roles that the same policies name in the same way count once.
        $bySignature = [ordered]@{}
        foreach ($role in $named) {
            $signature = '{0}|{1}|{2}' -f (@($included[$role] | Sort-Object) -join ','), (@($excluded[$role] | Sort-Object) -join ','), ($role -in $roleIds)
            if (-not $bySignature.Contains($signature)) { $bySignature[$signature] = $role }
        }
        $kept = @($bySignature.Values)
        $always = ($acting -and $acting.Contains([string]$userId)) -or @(@($eligible[$userId]) | Where-Object { $_ -in $roleIds -and $_ -notin $named }).Count -gt 0
        $combos = [System.Collections.Generic.List[object]]::new()
        for ($mask = 0; $mask -lt [math]::Pow(2, $kept.Count); $mask++) {
            $subset = @(for ($bit = 0; $bit -lt $kept.Count; $bit++) { if ($mask -band (1 -shl $bit)) { $kept[$bit] } })
            if ($always -or @($subset | Where-Object { $_ -in $roleIds }).Count -gt 0) { $combos.Add($subset) }
        }
        if ($combos.Count -eq 0) { $combos.Add(@()) }
        $states[[string]$userId] = $combos.ToArray()
    }
    $states
}

function Test-CAInvUserInScope {
    <#
    .SYNOPSIS
    Whether a policy (a ConvertTo-CAInvUserScope result) applies to a user: Covered, Excluded, NotIncluded or Unknown.
    .DESCRIPTION
    Microsoft Learn: the exclude action overrides the include action in a policy. A user is excluded by its id, a
    group it is a transitive member of, a role it actively holds or its guest type, and included the same way or by
    All users. A group that no longer exists includes and excludes nobody. Excluded and Unknown carry Via (user,
    group, role, role definition, guest type, tenant) and Id. Unknown means a group or role could not be read, or the guest type is
    limited to specific external tenants: the home tenant of a user is not on its user object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Scope,
        [Parameter(Mandatory)] [string] $UserId,
        [AllowEmptyString()] [string] $GuestType = '',
        [Parameter(Mandatory)] [hashtable] $Groups,
        [Parameter(Mandatory)] [hashtable] $Roles
    )
    $unknown = $null
    $excluded = $null
    if ($Scope.ExcludeUsers.Contains($UserId)) { $excluded = [pscustomobject]@{ State = 'Excluded'; Via = 'user'; Id = $UserId } }
    if (-not $excluded -and $GuestType) {
        if ($Scope.ExcludeAllGuests) { $excluded = [pscustomobject]@{ State = 'Excluded'; Via = 'guest type'; Id = $GuestType } }
        elseif ($GuestType -in $Scope.ExcludeTypes) {
            if ($Scope.ExcludeAllTenants -or $GuestType -eq 'internalGuest') { $excluded = [pscustomobject]@{ State = 'Excluded'; Via = 'guest type'; Id = $GuestType } }
            else { $unknown = [pscustomobject]@{ State = 'Unknown'; Via = 'tenant'; Id = $GuestType } }
        }
    }
    if (-not $excluded) {
        foreach ($groupId in $Scope.ExcludeGroups) {
            $info = $Groups[$groupId]
            if ($null -eq $info -or $info.Error) { if (-not $unknown) { $unknown = [pscustomobject]@{ State = 'Unknown'; Via = 'group'; Id = $groupId } }; continue }
            if ($info.Set.Contains($UserId)) { $excluded = [pscustomobject]@{ State = 'Excluded'; Via = 'group'; Id = $groupId }; break }
        }
    }
    if (-not $excluded) {
        foreach ($roleId in $Scope.ExcludeRoles) {
            $info = $Roles[$roleId]
            if ($null -eq $info -or $info.Error) { if (-not $unknown) { $unknown = [pscustomobject]@{ State = 'Unknown'; Via = 'role'; Id = $roleId } }; continue }
            if (-not $info.Set.Contains($UserId)) { continue }
            if ($info['Doubt']) { if (-not $unknown) { $unknown = [pscustomobject]@{ State = 'Unknown'; Via = 'role definition'; Id = $roleId } }; continue }
            $excluded = [pscustomobject]@{ State = 'Excluded'; Via = 'role'; Id = $roleId }; break
        }
    }

    $maybe = $null
    $included = $Scope.IncludeAll -or $Scope.IncludeUsers.Contains($UserId) -or ($GuestType -and $Scope.IncludeAllGuests)
    if (-not $included -and $GuestType -and $GuestType -in $Scope.IncludeTypes) {
        if ($Scope.IncludeAllTenants -or $GuestType -eq 'internalGuest') { $included = $true }
        else { $maybe = [pscustomobject]@{ State = 'Unknown'; Via = 'tenant'; Id = $GuestType } }
    }
    if (-not $included) {
        foreach ($groupId in $Scope.IncludeGroups) {
            $info = $Groups[$groupId]
            if ($null -eq $info -or $info.Error) { if (-not $maybe) { $maybe = [pscustomobject]@{ State = 'Unknown'; Via = 'group'; Id = $groupId } }; continue }
            if ($info.Set.Contains($UserId)) { $included = $true; break }
        }
    }
    if (-not $included) {
        foreach ($roleId in $Scope.IncludeRoles) {
            $info = $Roles[$roleId]
            # A role that is also excluded reaches nobody, whatever could not be read about it.
            if ($roleId -in $Scope.ExcludeRoles -and ($null -eq $info -or $info.Error -or $info['Doubt'])) { continue }
            if ($null -eq $info -or $info.Error) { if (-not $maybe) { $maybe = [pscustomobject]@{ State = 'Unknown'; Via = 'role'; Id = $roleId } }; continue }
            if (-not $info.Set.Contains($UserId)) { continue }
            if ($info['Doubt']) { if (-not $maybe) { $maybe = [pscustomobject]@{ State = 'Unknown'; Via = 'role definition'; Id = $roleId } }; continue }
            $included = $true; break
        }
    }
    # An exclusion is only reported for a policy that includes the user (or may): it decides nothing otherwise.
    if ($excluded) { if ($included -or $maybe) { return $excluded }; return [pscustomobject]@{ State = 'NotIncluded'; Via = ''; Id = '' } }
    if ($included) {
        if ($unknown) { return $unknown }
        return [pscustomobject]@{ State = 'Covered'; Via = ''; Id = '' }
    }
    if ($maybe) { return $maybe }
    [pscustomobject]@{ State = 'NotIncluded'; Via = ''; Id = '' }
}

function Format-CAInvUserName {
    # "Display name (upn)" for a user object, else whichever is set, else the id.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $User)
    $display = [string]$User.displayName
    $upn = [string]$User.userPrincipalName
    if ($display -and $upn -and $display -ne $upn) { return "$display ($upn)" }
    if ($display) { return $display }
    if ($upn) { return $upn }
    [string]$User.id
}

function Get-CAInvDecidingPolicy {
    <#
    .SYNOPSIS
    Which policies in -Judge a coverage result that is Passed really needs.
    .DESCRIPTION
    -Policies and -Slices are what Get-CAInvUserCoverage was asked with; they hold the policies in -Judge. A policy that the
    others make up for is left out, starting with the last one. Empty when none is needed, for example because every user
    whom they cover may be left out (an emergency account).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Policies,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Judge,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Users,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Slices
    )
    Write-CAInvTrace 'helper Get-CAInvDecidingPolicy'
    $groups = @{}
    $roles = @{}
    $scopes = [ordered]@{}
    foreach ($policy in @(@($Policies) + @($Slices | Where-Object { $_ } | ForEach-Object { $_.Policies }) | Where-Object { $_ })) {
        if (-not $scopes.Contains([string]$policy.id)) { $scopes[[string]$policy.id] = ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roles }
    }
    # Users with the same policies are one pattern, so every user is looked at once. Who may be left out does not count.
    $allowed = @()
    try { $allowed = @((Get-CAInvUserCoverage -Policies @() -Users $Users).Allowed | ForEach-Object Id) }
    # Every user counts then. That can keep a policy that is not needed, never the other way around.
    catch { if (-not (Test-CAInvReadError $_)) { throw } }
    $patterns = @{}
    foreach ($user in @($Users | Where-Object { $_ -and [string]$_.id -notin $allowed })) {
        $asked = @{ UserId = [string]$user.id; GuestType = Get-CAInvUserGuestType -User $user; Groups = $groups; Roles = $roles }
        $covering = @(foreach ($id in $scopes.Keys) { if ((Test-CAInvUserInScope -Scope $scopes[$id] @asked).State -eq 'Covered') { $id } })
        $patterns[$covering -join '|'] = $covering
    }
    $plain = @($Policies | Where-Object { $_ } | ForEach-Object { [string]$_.id })
    $parts = @($Slices | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Ids = @($_.Policies | ForEach-Object { [string]$_.id }) } })
    function Test-Enough([string[]] $Without) {
        foreach ($pattern in $patterns.Values) {
            $left = @($pattern | Where-Object { $_ -notin $Without })
            if (@($left | Where-Object { $_ -in $plain }).Count -gt 0) { continue }
            if ($parts.Count -eq 0) { return $false }
            foreach ($part in $parts) { if (@($left | Where-Object { $_ -in $part.Ids }).Count -eq 0) { return $false } }
        }
        $true
    }
    $without = @()
    for ($n = $Judge.Count - 1; $n -ge 0; $n--) {
        if (Test-Enough @($without + [string]$Judge[$n].id)) { $without += [string]$Judge[$n].id }
    }
    @($Judge | Where-Object { [string]$_.id -notin $without })
}

function Get-CAInvUserOverlap {
    <#
    .SYNOPSIS
    Which of -Users a policy in -First and a policy in -Second both apply to.
    .DESCRIPTION
    Only the user conditions are compared (Test-CAInvUserInScope); the caller chooses policies whose other conditions
    overlap.
    .OUTPUTS
    Users (proven in both), FirstPolicies (the policies in -First that reach one of them) and Unread (the number of users for
    whom a group, role or tenant that cannot be read decides).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $First,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Second,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Users
    )
    Write-CAInvTrace 'helper Get-CAInvUserOverlap'
    $groups = @{}
    $roles = @{}
    $firstScopes = @(foreach ($policy in $First) { ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roles })
    $secondScopes = @(foreach ($policy in $Second) { ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roles })
    $both = [System.Collections.Generic.List[object]]::new()
    $reaching = [System.Collections.Generic.List[object]]::new()
    $unread = 0
    foreach ($user in @($Users | Where-Object { $_ })) {
        $asked = @{ UserId = [string]$user.id; GuestType = Get-CAInvUserGuestType -User $user; Groups = $groups; Roles = $roles }
        $inFirst = @(foreach ($scope in $firstScopes) { [pscustomobject]@{ Policy = $scope.Policy; State = (Test-CAInvUserInScope -Scope $scope @asked).State } })
        if (@($inFirst | Where-Object State -in 'Covered', 'Unknown').Count -eq 0) { continue }
        $inSecond = @(foreach ($scope in $secondScopes) { (Test-CAInvUserInScope -Scope $scope @asked).State })
        if ($inFirst.State -contains 'Covered' -and $inSecond -contains 'Covered') {
            $both.Add($user)
            foreach ($hit in @($inFirst | Where-Object State -eq 'Covered')) { if ($hit.Policy -notin $reaching) { $reaching.Add($hit.Policy) } }
        }
        elseif ($inSecond -contains 'Covered' -or $inSecond -contains 'Unknown') { $unread++ }
    }
    [pscustomobject]@{ Users = $both.ToArray(); FirstPolicies = $reaching.ToArray(); Unread = $unread }
}

function Get-CAInvUserCoverage {
    <#
    .SYNOPSIS
    Per user: is the user included, and not excluded, by at least one policy that meets the check?
    .DESCRIPTION
    Coverage checks judge the outcome, not the policy design: one all-users policy, personas (a policy per group
    of members, guests or admins) or numbered schemes all pass when every user ends up covered.
    -Policies are the enabled policies that meet the check's own grant and target and are not narrowed
    (Get-CAInvPolicyNarrowing); -Users the population (Get-CAInvCoverageUser). Groups and roles of -Policies are
    read once per run; a group that no longer exists includes and excludes nobody (MP.CA.Inv.Foundation-05).
    A user that no policy covers is allowed when it holds Directory Synchronization Accounts (Microsoft's
    Conditional Access templates exclude that role, see MP.CA.Inv.Identity-05) or is a configured emergency account
    (CAInventory.EmergencyAccountId or EmergencyAccountUpn). Any other uncovered user fails the check. Without
    configured emergency accounts, an uncovered Global Administrator is not judged: when only those are
    left the result is Skipped. A user whose coverage depends on a read that failed is never Passed.
    -Narrowed are the policies that would meet the check but apply to only part of the sign-ins: for an uncovered
    user they are named, using only groups already read for -Policies. -Roles maps user ids to their admin roles and
    adds a Roles column. -GuestTypeColumn adds a first column with the guest type of each user.
    -Slices (Get-CAInvPlatformSlice) are policies that each apply to some device platforms: a user is also covered when
    every slice has a policy that covers the user. In a slice with Doubt (Get-CAInvPolicySlice) a user without a policy
    is Unknown instead of uncovered. DoubtVia says what is not known: 'application' (the default), 'location' or
    'combination' (more combinations of locations than the check compares).
    A custom role in a policy includes and excludes nobody (Get-CAInvPolicyRoleHolder). When it is not known whether a role
    is custom, a user for whom it decides is Unknown.
    .OUTPUTS
    Verdict (Passed, Failed or Skipped), Total (0 when only allowed users were found), Covered, Rows (uncovered, unknown, allowed users and deleted groups),
    Evidence, Summary (for Failed and Skipped), Note (for Passed), FirstCover (user id -> the first policy that covers the user),
    Uncovered, Unknown, Allowed and Gone (the deleted group ids). For a short finding: Count ('3 of 5 users are covered.'),
    ShortRows (Rows with a short Why, and the policies that cover a user for part of the sign-ins in a column of their own),
    EmergencyConfigured, MaybeEmergency (how many uncovered users are Global Administrator while no emergency account is configured), MaybeEmergencyId, CandidatesError and
    CustomRolePolicies (the policies that target a custom role an uncovered user holds).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Users,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Narrowed,
        [string[]] $Allow = @(),
        [hashtable] $Roles = @{},
        [switch] $GuestTypeColumn,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Slices,
        [hashtable] $RoleStates = @{}
    )
    Write-CAInvTrace 'helper Get-CAInvUserCoverage'
    $Policies = @($Policies | Where-Object { $_ })
    $Users = @($Users | Where-Object { $_ })
    $Narrowed = @($Narrowed | Where-Object { $_ })
    $groups = @{}
    $roleSets = @{}
    $scopes = @(foreach ($policy in $Policies) { ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roleSets })
    # One scope per policy, also when it is in more than one slice.
    $sliceScopes = [System.Collections.Generic.Dictionary[string, object]]::new()
    foreach ($policy in @($Slices | Where-Object { $_ } | ForEach-Object { $_.Policies })) {
        if (-not $sliceScopes.ContainsKey([string]$policy.id)) { $sliceScopes[[string]$policy.id] = ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roleSets }
    }
    $needsType = $GuestTypeColumn -or @(@($scopes) + @($sliceScopes.Values) | Where-Object { $_.IncludeAllGuests -or $_.ExcludeAllGuests -or $_.IncludeTypes.Count -gt 0 -or $_.ExcludeTypes.Count -gt 0 }).Count -gt 0

    $covered = 0
    $firstCover = @{}
    $open = [System.Collections.Generic.List[object]]::new()
    $kinds = @{}
    foreach ($user in $Users) {
        $id = [string]$user.id
        $type = if ($needsType) { Get-CAInvUserGuestType -User $user } else { '' }
        $outcomes = [System.Collections.Generic.List[object]]::new()
        $stateList = [System.Collections.Generic.List[object]]::new()
        if ($RoleStates.ContainsKey($id)) { foreach ($state in @($RoleStates[$id])) { $stateList.Add($state) } } else { $stateList.Add(@()) }
        foreach ($state in $stateList) {
            $stateRoles = $roleSets
            if (@($state).Count -gt 0) {
                # A copy per state: the cached role sets are shared by the whole run and stay unchanged.
                $stateRoles = @{}
                foreach ($key in $roleSets.Keys) { $stateRoles[$key] = $roleSets[$key] }
                foreach ($roleId in @($state)) {
                    if (-not $roleSets.ContainsKey($roleId)) { continue }
                    if (-not $kinds.ContainsKey($roleId)) { $kinds[$roleId] = Get-CAInvPolicyRoleKind -RoleId $roleId }
                    if ($kinds[$roleId] -in 'Custom', 'Gone') { continue }
                    $entry = $roleSets[$roleId]
                    $set = [System.Collections.Generic.HashSet[string]]::new([string[]]@($entry.Set | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
                    [void]$set.Add($id)
                    $stateRoles[$roleId] = @{ Set = $set; Error = ''; Doubt = ($kinds[$roleId] -eq 'Unknown') }
                }
            }
            $exclusions = [System.Collections.Generic.List[object]]::new()
            $unknown = $null
            $hit = $null
            $inside = ''
            foreach ($scope in $scopes) {
                $result = Test-CAInvUserInScope -Scope $scope -UserId $id -GuestType $type -Groups $groups -Roles $stateRoles
                if ($result.State -eq 'Covered') { $hit = $scope; break }
                if ($result.State -eq 'Excluded') { $exclusions.Add([pscustomobject]@{ Policy = $scope.Name; Via = $result.Via; Id = $result.Id }) }
                elseif ($result.State -eq 'Unknown' -and -not $unknown) { $unknown = $result }
            }
            if (-not $hit -and $sliceScopes.Count -gt 0) {
                $states = @{}
                foreach ($key in $sliceScopes.Keys) { $states[$key] = Test-CAInvUserInScope -Scope $sliceScopes[$key] -UserId $id -GuestType $type -Groups $groups -Roles $stateRoles }
                $doubt = $null
                $complete = $true
                foreach ($slice in @($Slices | Where-Object { $_ })) {
                    $inSlice = @($slice.Policies | ForEach-Object { $states[[string]$_.id] })
                    if ($inSlice.State -contains 'Covered') { continue }
                    $unread = @($inSlice | Where-Object State -eq 'Unknown')
                    if ($unread.Count -eq 0) {
                        $app = [string](Get-CAInvProperty -InputObject $slice -Path 'Doubt' -Default '')
                        if (-not $app) {
                            $complete = $false
                            # The user is in a policy, but not in one for this part.
                            $in = @($sliceScopes.Keys | Where-Object { $states[$_].State -eq 'Covered' } | ForEach-Object { "'$($sliceScopes[$_].Name)'" })
                            if ($in.Count -gt 0) { $inside = "In $($in -join ', '), but not for $([string](Get-CAInvProperty -InputObject $slice -Path 'Platform' -Default 'every sign-in'))" }
                            break
                        }
                        if (-not $doubt) { $doubt = [pscustomobject]@{ State = 'Unknown'; Via = [string](Get-CAInvProperty -InputObject $slice -Path 'DoubtVia' -Default 'application'); Id = $app; Group = [string](Get-CAInvProperty -InputObject $slice -Path 'DoubtGroup' -Default ''); Filter = @(Get-CAInvProperty -InputObject $slice -Path 'DoubtFilter' -Default @()) } }
                        continue
                    }
                    $doubt = $unread[0]
                }
                if ($complete -and -not $doubt) {
                    # The first policy of the first slice that covers this user (states above), so the one named does cover the user.
                    $covering = @(@($Slices)[0].Policies | Where-Object { $states[[string]$_.id].State -eq 'Covered' } | Select-Object -First 1)
                    if ($covering.Count -eq 0) { $covering = @(@($Slices) | ForEach-Object { $_.Policies } | Where-Object { $states[[string]$_.id].State -eq 'Covered' } | Select-Object -First 1) }
                    $hit = if ($covering.Count -gt 0) { $sliceScopes[[string]$covering[0].id] } else { $sliceScopes[[string]@($Slices)[0].Policies[0].id] }
                }
                elseif ($complete -and -not $unknown) { $unknown = $doubt }
                if (-not $hit) {
                    foreach ($key in $sliceScopes.Keys) {
                        $name = $sliceScopes[$key].Name
                        if ($states[$key].State -eq 'Excluded' -and $name -notin @($exclusions | ForEach-Object Policy)) { $exclusions.Add([pscustomobject]@{ Policy = $name; Via = $states[$key].Via; Id = $states[$key].Id }) }
                    }
                }
            }
            $outcomes.Add([pscustomobject]@{ Hit = $hit; Exclusions = $exclusions.ToArray(); Unknown = $unknown; Inside = $inside })
        }
        # The first state that leaves the user uncovered decides, otherwise the first unknown state. Covered needs every state.
        $deciding = @($outcomes | Where-Object { -not $_.Hit -and -not $_.Unknown } | Select-Object -First 1)
        if ($deciding.Count -eq 0) { $deciding = @($outcomes | Where-Object { -not $_.Hit } | Select-Object -First 1) }
        if ($deciding.Count -eq 0) { $covered++; $firstCover[$id] = $outcomes[0].Hit.Policy; continue }
        $decision = $deciding[0]
        $open.Add([pscustomobject]@{
                User = $user; Id = $id; GuestType = $type; Status = $(if ($decision.Unknown) { 'Unknown' } else { 'Uncovered' })
                Unknown = $decision.Unknown; Exclusions = $decision.Exclusions; Narrowed = @(); Inside = $decision.Inside
            })
    }

    $emergencyConfigured = $false
    $syncError = ''
    $candidatesError = ''
    if ($open.Count -gt 0) {
        $syncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
        try {
            $sync = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-CAInvRoleHolderIds -RoleId $syncRole), [System.StringComparer]::OrdinalIgnoreCase)
            foreach ($item in $open) { if ($sync.Contains($item.Id)) { $item.Status = 'Sync' } }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $syncError = [string]$_.Exception.Message
            Write-Verbose "Directory Synchronization Accounts holders could not be read: $syncError"
            foreach ($item in @($open | Where-Object Status -eq 'Uncovered')) { $item.Status = 'Unknown'; $item.Unknown = [pscustomobject]@{ State = 'Unknown'; Via = 'sync'; Id = $syncRole } }
        }
        if (@($open | Where-Object { $_.Status -in @('Uncovered', 'Unknown') }).Count -gt 0) {
            $emergency = @(Read-CAInvEmergencyAccount | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default '') } | Where-Object { $_ })
            $emergencyConfigured = $emergency.Count -gt 0
            foreach ($item in $open) { if ($item.Status -in @('Uncovered', 'Unknown') -and $item.Id -in $emergency) { $item.Status = 'Emergency' } }
        }
    }

    # Without configured emergency accounts, only a permanent Global Administrator can be one that nobody named.
    $candidates = @()
    if (-not $emergencyConfigured -and @($open | Where-Object Status -eq 'Uncovered').Count -gt 0) {
        try { $candidates = @(Get-CAInvEmergencyCandidateId) }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $candidatesError = [string]$_.Exception.Message
            Write-Verbose "The Global Administrators could not be read: $candidatesError"
            $candidates = @($open | ForEach-Object Id)
        }
    }

    # Name the narrowed policies that would cover an uncovered user. Their groups are read only now, once per run.
    $uncoveredItems = @($open | Where-Object Status -eq 'Uncovered')
    $narrowedUsed = [System.Collections.Generic.List[string]]::new()
    if ($uncoveredItems.Count -gt 0 -and $Narrowed.Count -gt 0) {
        $narrowScopes = @(foreach ($policy in $Narrowed) { ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roleSets })
        foreach ($item in $uncoveredItems) {
            $item.Narrowed = @(foreach ($scope in $narrowScopes) {
                    if ((Test-CAInvUserInScope -Scope $scope -UserId $item.Id -GuestType $item.GuestType -Groups $groups -Roles $roleSets).State -eq 'Covered') {
                        $labels = @(Get-CAInvPolicyNarrowing -Policy $scope.Policy -Allow $Allow | ForEach-Object Label)
                        "'$($scope.Name)'$(if ($labels.Count -gt 0) { " ($($labels -join ', '))" })"
                        if ($scope.Name -notin $narrowedUsed) { $narrowedUsed.Add($scope.Name) }
                    }
                })
        }
    }

    # A policy that an uncovered user would fall under when Conditional Access did support custom roles.
    $customUsed = @(if ($uncoveredItems.Count -gt 0) {
            foreach ($scope in @(@($scopes) + @($sliceScopes.Values))) {
                $ignored = @($scope.IncludeRoles | ForEach-Object { $roleSets[$_] } | Where-Object { $_ -and $_['Ignored'] -and $_['Ignored'].Count -gt 0 })
                if ($ignored.Count -eq 0) { continue }
                # A policy that excludes the user would not cover it either way, so ask as if it included everyone.
                $wide = $scope.PSObject.Copy()
                $wide.IncludeAll = $true
                $wouldCover = @($uncoveredItems | Where-Object {
                        $item = $_
                        @($ignored | Where-Object { $_['Ignored'].Contains($item.Id) }).Count -gt 0 -and
                            (Test-CAInvUserInScope -Scope $wide -UserId $item.Id -GuestType $item.GuestType -Groups $groups -Roles $roleSets).State -eq 'Covered'
                    })
                if ($wouldCover.Count -gt 0) { $scope.Name }
            }
        }) | Select-Object -Unique
    $customUsed = @($customUsed)

    $gone = @($groups.Keys | Where-Object { $groups[$_].Gone } | Sort-Object)
    $order = @{ Uncovered = 0; Unknown = 1; Emergency = 2; Sync = 3 }
    $sorted = @($open | Sort-Object @{ Expression = { $order[$_.Status] } }, @{ Expression = { Format-CAInvUserName $_.User } })
    $shown = @($sorted | Select-Object -First 50)
    $groupIds = @($shown | ForEach-Object { @($_.Exclusions) + @($_.Unknown) } | Where-Object { $_ -and $_.Via -eq 'group' } | ForEach-Object Id) + $gone
    $groupNames = if ($groupIds.Count -gt 0) { Resolve-CAInvName -Id @($groupIds | Select-Object -Unique) -Max 50 } else { @{} }
    $roleIds = @($shown | ForEach-Object { @($_.Exclusions) + @($_.Unknown) } | Where-Object { $_ -and $_.Via -in 'role', 'role definition' } | ForEach-Object Id)
    $roleNames = if ($roleIds.Count -gt 0) { Get-CAInvRoleName -Id @($roleIds | Select-Object -Unique) } else { @{} }
    $typeNames = Get-CAInvGuestTypeNames
    $policyCount = $scopes.Count

    $rows = [System.Collections.Generic.List[object]]::new()
    $shortRows = [System.Collections.Generic.List[object]]::new()
    $anyNarrowed = @($open | Where-Object { @($_.Narrowed).Count -gt 0 }).Count -gt 0
    $evidence = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $sorted) {
        $isShown = $rows.Count -lt 50
        $why = switch ($item.Status) {
            'Emergency' { 'Configured emergency account (CAInventory.EmergencyAccountId or EmergencyAccountUpn)' }
            'Sync' { 'Holds Directory Synchronization Accounts, which Microsoft''s templates exclude (see MP.CA.Inv.Identity-05)' }
            'Unknown' {
                $u = $item.Unknown
                $name = if ($u.Via -eq 'group') { [string]$groupNames[$u.Id] } elseif ($u.Via -in 'role', 'role definition') { [string]$roleNames[$u.Id] } else { [string]$u.Id }
                if (-not $name) { $name = [string]$u.Id }
                switch ($u.Via) {
                    'group' { "The members of group $name could not be read" }
                    'role' { "The active holders of role $name could not be read" }
                    'role definition' { "Holds role $name, whose definition could not be read. Conditional Access does not apply to a custom role" }
                    'tenant' { "A policy includes or excludes $($typeNames[$u.Id]) only for specific external tenants, and the home tenant of a user cannot be read" }
                    'sync' { 'Could not read whether the user holds Directory Synchronization Accounts' }
                    'location' { 'Covered at some locations. Which locations are trusted is not known' }
                    'combination' { 'Covered at each location on its own. The policies name locations in more combinations than this check can compare' }
                    'application' { "Application $name is excluded by a policy. Whether another policy covers it for this user depends on $(@($(if ($u.Group) { "whether it is part of $($u.Group)" }), $(if (@($u.Filter).Count -gt 0) { "the application filter of $(@($u.Filter | ForEach-Object { "'$_'" }) -join ', ')" }) | Where-Object { $_ }) -join ' and on ')" }
                }
            }
            default {
                $parts = @(foreach ($exclusion in $item.Exclusions) {
                        $target = switch ($exclusion.Via) {
                            'user' { 'the user' }
                            'group' { "group $(if ($groupNames[$exclusion.Id]) { $groupNames[$exclusion.Id] } else { $exclusion.Id })" }
                            'role' { "role $(if ($roleNames[$exclusion.Id]) { $roleNames[$exclusion.Id] } else { $exclusion.Id })" }
                            'guest type' { "guest type $($typeNames[$exclusion.Id])" }
                        }
                        "Excluded by '$($exclusion.Policy)' via $target"
                    })
                if ($item.Inside) { $parts += $item.Inside }
                elseif ($parts.Count -eq 0) { $parts = @('Not included by any policy that meets this check') }
                elseif ($parts.Count -lt $policyCount) { $parts += 'not included by the other policies that meet this check' }
                if (@($item.Narrowed).Count -gt 0) { $parts += "covered only for part of the sign-ins by $(@($item.Narrowed) -join ', ')" }
                $parts -join '; '
            }
        }
        $result = switch ($item.Status) { 'Uncovered' { 'Not covered' } 'Unknown' { 'Unknown' } default { 'Allowed' } }
        $row = [ordered]@{}
        if ($GuestTypeColumn) { $row['Guest type'] = $(if ($item.GuestType) { $typeNames[$item.GuestType] } else { 'Member' }) }
        $row['User'] = Format-CAInvUserName $item.User
        if ($Roles.Count -gt 0) { $row['Roles'] = [string]$Roles[$item.Id] }
        $row['Result'] = $result
        $row['Why'] = $why
        if ($isShown) {
            $rows.Add([pscustomobject]$row)
            $short = [ordered]@{}
            foreach ($key in $row.Keys) { $short[$key] = $row[$key] }
            $short['Why'] = switch ($item.Status) {
                'Emergency' { 'Emergency account' }
                'Sync' { 'Directory Synchronization Accounts' }
                'Unknown' { $why }
                default {
                    $reason = @($parts | Where-Object { $_ -like "Excluded by '*" -or $_ -eq $item.Inside }) -join '; '
                    if (-not $reason) { $reason = 'Not included' }
                    if (-not $emergencyConfigured -and $item.Id -in $candidates) { $reason += '; Global Administrator' }
                    $reason
                }
            }
            if ($anyNarrowed) { $short['Partly covered by'] = @($item.Narrowed | ForEach-Object { $_ -replace "^'(.*)'( \(.*\))?$", '$1' }) -join ', ' }
            $shortRows.Add([pscustomobject]$short)
        }
        if ($evidence.Count -lt 500) { $evidence.Add([pscustomobject]@{ Id = $item.Id; UserPrincipalName = [string]$item.User.userPrincipalName; Result = $result; Why = $why }) }
    }
    foreach ($groupId in $gone) {
        $row = [ordered]@{}
        if ($GuestTypeColumn) { $row['Guest type'] = '' }
        $row['User'] = "$($groupNames[$groupId]) (group)"
        if ($Roles.Count -gt 0) { $row['Roles'] = '' }
        $row['Result'] = 'Ignored'
        $row['Why'] = 'Group no longer exists (see MP.CA.Inv.Foundation-05), so it includes and excludes nobody'
        $rows.Add([pscustomobject]$row)
        $short = [ordered]@{}
        foreach ($key in $row.Keys) { $short[$key] = $row[$key] }
        $short['Why'] = 'Deleted group, includes and excludes nobody'
        if ($anyNarrowed) { $short['Partly covered by'] = '' }
        $shortRows.Add([pscustomobject]$short)
    }

    $uncovered = @($open | Where-Object Status -eq 'Uncovered')
    $unknownItems = @($open | Where-Object Status -eq 'Unknown')
    $allowed = @($open | Where-Object { $_.Status -in @('Emergency', 'Sync') })
    # An emergency account or Directory Synchronization Account that no policy covers is allowed. With nobody else, nobody is left to judge.
    $onlyAllowed = $Users.Count -gt 0 -and $allowed.Count -eq $Users.Count
    $total = if ($onlyAllowed) { 0 } else { $Users.Count }
    $count = if ($onlyAllowed) { "The only $(if ($allowed.Count -eq 1) { 'user found is an emergency account or a Directory Synchronization Account' } else { 'users found are emergency accounts or Directory Synchronization Accounts' }), and no policy that counts covers $(if ($allowed.Count -eq 1) { 'it' } else { 'them' })." }
        elseif ($total -eq 0) { 'No users are in scope, so no user was tested against the policy.' }
        else { "$covered of $(Format-CAInvCount $total 'user') $(if ($covered -eq 1 -or $total -eq 1) { 'is' } else { 'are' }) covered." }
    $names = Format-CAInvNameList -Names @($uncovered | Sort-Object { Format-CAInvUserName $_.User } | ForEach-Object { Format-CAInvUserName $_.User })
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add($count)
    if ($uncovered.Count -gt 0) {
        $isAre = if ($uncovered.Count -eq 1) { 'is' } else { 'are' }
        $maybe = @($uncovered | Where-Object { -not $emergencyConfigured -and $_.Id -in $candidates })
        $parts.Add("$(Format-CAInvCount $uncovered.Count 'user') $isAre not covered$(if ($emergencyConfigured) { ' and not an emergency account' }): $names.")
        if (-not $emergencyConfigured) {
            $who = if ($maybe.Count -eq $uncovered.Count) { $(if ($maybe.Count -eq 1) { 'this is an emergency account' } else { 'these are emergency accounts' }) } else { "$($maybe.Count) of them $(if ($maybe.Count -eq 1) { 'is an emergency account' } else { 'are emergency accounts' })" }
            if ($candidatesError) { $parts.Add("The Global Administrators could not be read ($candidatesError), so it cannot be told whether one of these users is an emergency account. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.") }
            else { $parts.Add("No emergency accounts are configured$(if ($maybe.Count -gt 0) { ", so it cannot be told whether $who" }). Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.") }
        }
        $byNarrowed = @($uncovered | Where-Object { @($_.Narrowed).Count -gt 0 })
        if ($byNarrowed.Count -gt 0) {
            $parts.Add("$(Format-CAInvCount $narrowedUsed.Count 'policy' 'policies') would cover $(if ($byNarrowed.Count -eq $uncovered.Count) { $(if ($uncovered.Count -eq 1) { 'this user' } else { 'them' }) } else { "$($byNarrowed.Count) of them" }), but only for part of the sign-ins: $(@($narrowedUsed | ForEach-Object { "'$_'" }) -join ', ').")
        }
    }
    if ($customUsed.Count -gt 0) {
        $parts.Add("$(@($customUsed | ForEach-Object { "'$_'" }) -join ', ') $(if ($customUsed.Count -eq 1) { 'includes' } else { 'include' }) a custom role that an uncovered user holds. Conditional Access does not support custom roles, so include the user or a group instead.")
    }
    if ($unknownItems.Count -gt 0) {
        $vias = @($unknownItems | ForEach-Object { $_.Unknown.Via } | Select-Object -Unique)
        $groupNames = @($unknownItems | ForEach-Object { Get-CAInvProperty -InputObject $_.Unknown -Path 'Group' -Default '' } | Where-Object { $_ } | Select-Object -Unique)
        $applicationDoubt = @(
            if ($groupNames.Count -gt 0) { "whether an excluded application is part of $($groupNames -join ' or ')" }
            if (@($unknownItems | ForEach-Object { Get-CAInvProperty -InputObject $_.Unknown -Path 'Filter' -Default @() }).Count -gt 0) { 'which applications an application filter matches' }
        ) -join ' and '
        $reasons = @($vias | Where-Object { $_ -ne 'combination' } | ForEach-Object {
                switch ($_) { 'group' { 'group members' } 'role' { 'role holders' } 'role definition' { 'the definition of a role they hold' } 'tenant' { 'the home tenant of external users' } 'application' { $applicationDoubt } 'location' { 'which locations are trusted' } 'sync' { "Directory Synchronization Accounts holders$(if ($syncError) { " ($syncError)" })" } }
            })
        $why = @(
            if ($reasons.Count -gt 0) { "$($reasons -join ' and ') could not be read" }
            if ($vias -contains 'combination') { 'the policies name locations in more combinations than this check can compare' }
        ) -join ', and '
        $parts.Add("For $(Format-CAInvCount $unknownItems.Count 'user') it is not known whether $(if ($unknownItems.Count -eq 1) { 'the user is' } else { 'they are' }) covered, because $why.")
    }
    if ($open.Count -gt 50) { $parts.Add("The table shows the first 50 of $($open.Count).") }

    # Only a read that failed, or a home tenant that cannot be read, stands between these users and a verdict: not measured. The Verdict value stays Skipped; Complete-CAInvUserCoverage reports it as Review required.
    $proven = @($uncovered | Where-Object { $emergencyConfigured -or $_.Id -notin $candidates })
    $verdict = if ($proven.Count -gt 0) { 'Failed' }
        elseif ($uncovered.Count -gt 0 -or $unknownItems.Count -gt 0 -or $total -eq 0) { 'Skipped' }
        else { 'Passed' }
    $goneText = if ($gone.Count -gt 0) { " $(Format-CAInvCount $gone.Count 'group') that a policy uses no longer $(if ($gone.Count -eq 1) { 'exists' } else { 'exist' }) and $(if ($gone.Count -eq 1) { 'includes or excludes' } else { 'include or exclude' }) nobody (see MP.CA.Inv.Foundation-05)." } else { '' }
    $note = if ($verdict -ne 'Passed') { '' } else {
        " $count" + $(if ($allowed.Count -gt 0) { " $(Format-CAInvCount $allowed.Count 'user') $(if ($allowed.Count -eq 1) { 'is' } else { 'are' }) left out as allowed: emergency accounts or Directory Synchronization Accounts." }) + $goneText
    }
    [pscustomobject]@{
        Verdict    = $verdict
        Total      = $total
        Covered    = $covered
        Rows       = $rows.ToArray()
        Evidence   = $evidence.ToArray()
        Summary    = $(if ($verdict -eq 'Passed') { '' } else { ($parts -join ' ') + $goneText })
        Note       = $note
        FirstCover = $firstCover
        Uncovered  = $uncovered
        Unknown    = $unknownItems
        Allowed    = $allowed
        Gone       = $gone
        Count      = $count
        ShortRows  = $shortRows.ToArray()
        EmergencyConfigured = $emergencyConfigured
        MaybeEmergency      = @($uncovered | Where-Object { -not $emergencyConfigured -and $_.Id -in $candidates }).Count
        MaybeEmergencyId    = @($uncovered | Where-Object { -not $emergencyConfigured -and $_.Id -in $candidates } | ForEach-Object Id)
        CandidatesError     = $candidatesError
        CustomRolePolicies  = $customUsed
        # What Get-CAInvCoverageRoute needs to work out which policies would cover an uncovered user.
        Basis               = $(if ($uncovered.Count -gt 0) {
                @{
                    Plain = $scopes; Sliced = @($sliceScopes.Values); Slices = @($Slices | Where-Object { $_ }); Groups = $groups; Roles = $roleSets
                    CoveredUsers = @($Users | Where-Object { $firstCover.ContainsKey([string]$_.id) } | Select-Object -First 200); Administrators = $Roles.Count -gt 0
                }
            })
    }
}

function Complete-CAInvUserCoverage {
    <#
    .SYNOPSIS
    Completes a check as Failed or Review required (Investigate, Undecided) from a Get-CAInvUserCoverage result that did not pass.
    .DESCRIPTION
    The finding is -Lead with the count, the table of policies, the table of users and the raw data. The fix brings the
    uncovered users under -CountedPolicy, or is -Fix when the check knows a better one. A Skipped result gets the fix for what
    is missing (Get-CAInvCoverageSkipFix), whatever -Fix says. A result that is not decided proves no gap, so a target set does not count it as one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Coverage,
        # One sentence with the gap. The count of covered users comes behind it.
        [Parameter(Mandatory)] [string] $Lead,
        [Parameter(Mandatory)] [string] $Expected,
        [AllowNull()] [object[]] $AffectedObjects,
        # Rows (Policy, State, Counted) of every policy the check looked at.
        [AllowNull()] [object[]] $PolicyTable,
        [AllowNull()] [System.Collections.IDictionary] $Fact,
        # The policies for the raw data. Without it: -AffectedObjects.
        [AllowNull()] [object[]] $EvidencePolicy,
        # Other raw data the verdict rests on: name -> data.
        [AllowNull()] [System.Collections.IDictionary] $EvidenceMore,
        # The end state for the fix, such as 'bring the users in the table under a policy that already blocks device code flow.'
        [string] $Goal = 'bring the users in the table under a policy that already counts.',
        # The policies that already count. Without it: -AffectedObjects.
        [AllowNull()] [object[]] $CountedPolicy,
        # The check wants a block, so users may be added to a policy that blocks.
        [switch] $Block,
        # Names of policies that would count once they are on.
        [AllowNull()] [string[]] $Ready,
        # The users are guests, and the values of a policy to create when none can take them.
        [switch] $Guest,
        [AllowNull()] [System.Collections.IDictionary] $Settings,
        [AllowNull()] [string[]] $WatchOut,
        [AllowNull()] [System.Collections.IDictionary] $Link,
        [string[]] $Permission = @('Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'),
        [string] $Fix
    )
    Write-CAInvTrace 'helper Complete-CAInvUserCoverage'
    $policies = @($AffectedObjects | Where-Object { $_ })
    $raw = if ($EvidencePolicy) { @($EvidencePolicy) } else { $policies }
    $evidence = [ordered]@{}
    if ($EvidenceMore) { foreach ($name in $EvidenceMore.Keys) { $evidence[$name] = $EvidenceMore[$name] } }
    $evidence.policies = @(Get-CAInvPolicyEvidence $raw)
    $evidence.users = @($Coverage.Evidence)
    $facts = [ordered]@{}
    if ($Fact) { foreach ($label in $Fact.Keys) { $facts[$label] = $Fact[$label] } }
    if ($Coverage.CustomRolePolicies.Count -gt 0) {
        $facts['Custom role'] = "$(@($Coverage.CustomRolePolicies | ForEach-Object { "'$_'" }) -join ', ') $(if ($Coverage.CustomRolePolicies.Count -eq 1) { 'includes' } else { 'include' }) a custom role that an uncovered user holds. Conditional Access ignores custom roles."
    }
    $common = @{
        PolicyTable = $PolicyTable; Table = $Coverage.ShortRows; MaxRows = 60; Fact = $facts
        Evidence = @([pscustomobject]$evidence)
    }
    if ($Coverage.Verdict -eq 'Failed') {
        if (-not $Fix) {
            $counted = @(if ($PSBoundParameters.ContainsKey('CountedPolicy')) { $CountedPolicy | Where-Object { $_ } } else { $policies })
            $steps = @(Get-CAInvCoverageStep -Coverage $Coverage -Policies $counted -Block:$Block -Ready $Ready -Permission $Permission -Guest:$Guest -HasSettings:([bool]$Settings))
            $values = if (@($steps | Where-Object { $_ -like '*with the values in the table*' }).Count -gt 0) { $Settings }
            $Fix = Format-CAInvFix -Goal $Goal -Steps $steps -Settings $values -WatchOut (@(Get-CAInvCoverageWatchOut -Coverage $Coverage -WithStep) + @($WatchOut)) -Link $Link
        }
        return Complete-CAInvTest -Passed $false -Summary "$Lead $($Coverage.Count)" -Expected $Expected -AffectedObjects $policies -AffectedObjectType ConditionalAccess -Fix $Fix @common
    }
    # The lead states a gap, which nothing proved here.
    $summary = if ($Coverage.Total -eq 0) { "Not measured: there is no user to judge.$(if ($Coverage.Allowed.Count -gt 0) { " $($Coverage.Count)" })" }
        elseif ($Coverage.Unknown.Count -eq 0) { "Not decided: $(Format-CAInvCount $Coverage.Uncovered.Count 'user') without such a policy may be $(if ($Coverage.Uncovered.Count -eq 1) { 'an emergency account' } else { 'emergency accounts' }), and none are configured. $($Coverage.Count)" }
        else { "Not measured: for $(Format-CAInvCount ($Coverage.Unknown.Count + $Coverage.Uncovered.Count) 'user') the table says what is missing. $($Coverage.Count)" }
    Complete-CAInvTest -Investigate -Undecided -Summary $summary -Fix (Get-CAInvCoverageSkipFix -Coverage $Coverage -Permission $Permission) @common
}
