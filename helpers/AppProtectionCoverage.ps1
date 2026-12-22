function Get-CAInvUserIdSet {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $TenantUsers,
        [string[]] $IncludeUsers = @(),
        [string[]] $IncludeGroups = @(),
        [string[]] $ExcludeUsers = @(),
        [string[]] $ExcludeGroups = @(),
        # Users that actively hold an included or excluded role. Holders outside the tenant users are dropped.
        [string[]] $IncludeRoleUsers = @(),
        [string[]] $ExcludeRoleUsers = @(),
        [switch] $AllUsers,
        [System.Collections.Generic.List[string]] $MissingGroups,
        [System.Collections.Generic.HashSet[string]] $KnownUserIds
    )
    Write-CAInvTrace 'helper Get-CAInvUserIdSet'
    if ($IncludeUsers -contains 'GuestsOrExternalUsers') {
        throw 'Guest/external-user targeting cannot be resolved completely from the available audience.'
    }
    # 'None' is how Entra stores a policy that targets no users: it reaches nobody, which is a complete answer.
    # Passing -IncludeRoleUsers, even empty, says that the policy includes roles.
    $includesRoles = $PSBoundParameters.ContainsKey('IncludeRoleUsers')
    if ($IncludeUsers -contains 'None' -and $IncludeGroups.Count -eq 0 -and -not $includesRoles) {
        return [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    if ($TenantUsers.Count -eq 0) { throw 'The tenant user population is empty or unavailable.' }
    if ($null -ne $KnownUserIds) {
        $knownUsers = $KnownUserIds
    }
    else {
        $knownUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    if ($knownUsers.Count -eq 0) {
        foreach ($user in $TenantUsers) {
            $id = [string](Get-CAInvProperty $user 'id' '')
            if (-not $id) { throw 'The tenant user population contains a row without an ID.' }
            [void]$knownUsers.Add($id)
        }
    }
    $target = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($AllUsers -or $IncludeUsers -contains 'All') {
        foreach ($id in $knownUsers) { [void]$target.Add($id) }
    }
    foreach ($id in $IncludeUsers) {
        if ($id -in @('All', 'None', 'GuestsOrExternalUsers')) { continue }
        if (-not $knownUsers.Contains($id)) { throw "Included user '$id' did not resolve in the tenant population." }
        [void]$target.Add($id)
    }
    foreach ($id in $IncludeRoleUsers) { if ($knownUsers.Contains($id)) { [void]$target.Add($id) } }
    if ($IncludeGroups.Count -gt 0) {
        $gone = @()
        $members = Read-CAInvIdentityMembership -GroupIds $IncludeGroups -MissingGroupIds ([ref]$gone)
        foreach ($id in $gone) { if ($null -ne $MissingGroups -and $id -notin $MissingGroups) { $MissingGroups.Add($id) } }
        foreach ($groupId in $IncludeGroups) {
            if (-not $members.ContainsKey($groupId)) { throw "Included group '$groupId' was not measured." }
            foreach ($id in @($members[$groupId])) {
                if ($knownUsers.Contains([string]$id)) { [void]$target.Add([string]$id) }
            }
        }
    }
    $includedAnything = $AllUsers -or $IncludeUsers.Count -gt 0 -or $IncludeGroups.Count -gt 0 -or $includesRoles
    if ($target.Count -eq 0 -and -not $includedAnything) { throw 'The included user audience could not be resolved.' }
    foreach ($id in @($ExcludeUsers) + @($ExcludeRoleUsers)) { [void]$target.Remove([string]$id) }
    if ($ExcludeGroups.Count -gt 0) {
        $gone = @()
        $members = Read-CAInvIdentityMembership -GroupIds $ExcludeGroups -MissingGroupIds ([ref]$gone)
        foreach ($id in $gone) { if ($null -ne $MissingGroups -and $id -notin $MissingGroups) { $MissingGroups.Add($id) } }
        foreach ($groupId in $ExcludeGroups) {
            if (-not $members.ContainsKey($groupId)) { throw "Excluded group '$groupId' was not measured." }
            foreach ($id in @($members[$groupId])) { [void]$target.Remove([string]$id) }
        }
    }
    return $target
}

function Get-CAInvAppProtectionTargets {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $CollectionUri)
    Write-CAInvTrace 'helper Get-CAInvAppProtectionTargets'
    $policies = @(Read-CAInvGraph $CollectionUri)
    $result = [System.Collections.Generic.List[object]]::new()
    foreach ($policy in $policies) {
        $assigned = Get-CAInvProperty $policy 'isAssigned'
        if ($assigned -isnot [bool]) { throw "App protection policy '$($policy.id)' has no assignment state." }
        if (-not $assigned) { continue }
        $id = [string](Get-CAInvProperty $policy 'id' '')
        if (-not $id) { throw 'An assigned app protection policy has no ID.' }
        $assignments = @(Read-CAInvGraph "$CollectionUri/$([uri]::EscapeDataString($id))/assignments")
        $allLicensed = $false
        $includes = [System.Collections.Generic.List[string]]::new()
        $excludes = [System.Collections.Generic.List[string]]::new()
        foreach ($assignment in $assignments) {
            $target = Get-CAInvProperty $assignment 'target'
            if (-not $target) { throw "An assignment for app protection policy '$id' has no target." }
            $type = ([string](Get-CAInvProperty $target '@odata.type' '')) -replace '^#microsoft\.graph\.', ''
            $groupId = [string](Get-CAInvProperty $target 'groupId' '')
            switch ($type) {
                'allLicensedUsersAssignmentTarget' { $allLicensed = $true }
                'groupAssignmentTarget' {
                    if (-not $groupId) { throw "An included app protection group on '$id' has no group ID." }
                    $includes.Add($groupId)
                }
                'exclusionGroupAssignmentTarget' {
                    if (-not $groupId) { throw "An excluded app protection group on '$id' has no group ID." }
                    $excludes.Add($groupId)
                }
                default { throw "Unknown app protection assignment target '$type'." }
            }
        }
        $result.Add([pscustomobject]@{
            PolicyId=$id; PolicyName=[string](Get-CAInvProperty $policy 'displayName' '')
            AllLicensedUsers=$allLicensed; IncludeGroups=$includes.ToArray(); ExcludeGroups=$excludes.ToArray()
        })
    }
    return $result.ToArray()
}

function Get-CAInvCaMobilePlatforms {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)
    $condition = Get-CAInvProperty $Policy 'conditions.platforms'
    $include = @(Get-CAInvProperty $condition 'includePlatforms' @())
    $exclude = @(Get-CAInvProperty $condition 'excludePlatforms' @())
    $map = @{
        all='all'; windows='windows'; windowsphone='windows'; ios='iOS'; android='Android'; macos='macOS'; linux='Linux'
    }
    foreach ($value in @($include) + @($exclude)) {
        if (-not $map.ContainsKey(([string]$value).ToLowerInvariant())) {
            throw "Unknown Conditional Access platform '$value'."
        }
    }
    $platforms = if (-not $condition -or $include.Count -eq 0 -or 'all' -in @($include | ForEach-Object { ([string]$_).ToLowerInvariant() })) {
        @('iOS', 'Android')
    }
    else {
        @($include | ForEach-Object { $map[([string]$_).ToLowerInvariant()] } | Where-Object { $_ -in @('iOS', 'Android') })
    }
    @($platforms | Where-Object { $_ -notin @($exclude | ForEach-Object { $map[([string]$_).ToLowerInvariant()] }) } | Sort-Object -Unique)
}

function Test-CAInvAppProtectionAudience {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Policy,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Protections,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $TenantUsers
    )
    Write-CAInvTrace 'helper Test-CAInvAppProtectionAudience'
    $groups = @(Get-CAInvProperty $Policy 'conditions.users.includeGroups' @())
    $users = @(Get-CAInvProperty $Policy 'conditions.users.includeUsers' @())
    $rolesIn = @(Get-CAInvProperty $Policy 'conditions.users.includeRoles' @())
    $rolesOut = @(Get-CAInvProperty $Policy 'conditions.users.excludeRoles' @())
    # A role that is included and excluded reaches nobody.
    $includesRoles = $rolesIn.Count -gt 0
    $rolesIn = @($rolesIn | Where-Object { $_ -notin $rolesOut })
    $guestTypes = @(([string](Get-CAInvProperty $Policy 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' '')) -split ',' |
        ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
    $guestKnown = @('internalGuest', 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider')
    if ($guestTypes | Where-Object { $_ -notin $guestKnown }) {
        throw "Unknown guest/external-user exclusion type in '$($guestTypes -join ',')'."
    }
    $missingGroups = [System.Collections.Generic.List[string]]::new()
    $knownUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # Conditional Access sees the users that actively hold a built-in role.
    function Get-RoleUser($RoleId, $Side) {
        $holders = Get-CAInvPolicyRoleHolder -RoleId $RoleId
        if ($holders.Error) { throw $holders.Error }
        # Whether the role is custom is not known: its holders are counted in the widest audience only.
        if ($holders.Doubt) { $doubtRoles.Add($RoleId); if ($Side -eq 'Include') { $doubtIn.AddRange([string[]]@($holders.Set)) }; return }
        $holders.Set
    }
    $doubtRoles = [System.Collections.Generic.List[string]]::new()
    $doubtIn = [System.Collections.Generic.List[string]]::new()
    $roleUsersIn = @($rolesIn | Where-Object { $_ } | ForEach-Object { Get-RoleUser $_ 'Include' })
    $roleUsersOut = @($rolesOut | Where-Object { $_ } | ForEach-Object { Get-RoleUser $_ 'Exclude' })
    $userSet = @{
        TenantUsers = $TenantUsers; IncludeUsers = @($users | Where-Object { $_ }); IncludeGroups = $groups
        ExcludeUsers = @(Get-CAInvProperty $Policy 'conditions.users.excludeUsers' @()); ExcludeRoleUsers = @($roleUsersOut | Where-Object { $_ })
        ExcludeGroups = @(Get-CAInvProperty $Policy 'conditions.users.excludeGroups' @())
        MissingGroups = $missingGroups; KnownUserIds = $knownUsers
    }
    if ($includesRoles) { $userSet.IncludeRoleUsers = @(@($roleUsersIn) + @($doubtIn) | Where-Object { $_ }) }
    $target = Get-CAInvUserIdSet @userSet
    # The users the policy certainly applies to, whatever the unread role definitions say.
    $certain = $null
    if ($doubtRoles.Count -gt 0) {
        if ($includesRoles) { $userSet.IncludeRoleUsers = @($roleUsersIn | Where-Object { $_ }) }
        $doubtOut = @($rolesOut | Where-Object { $_ -in $doubtRoles } | ForEach-Object { (Get-CAInvPolicyRoleHolder -RoleId $_).Set })
        $userSet.ExcludeRoleUsers = @(@($roleUsersOut) + $doubtOut | Where-Object { $_ })
        $userSet.MissingGroups = [System.Collections.Generic.List[string]]::new()
        $certain = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-CAInvUserIdSet @userSet), [System.StringComparer]::OrdinalIgnoreCase)
    }
    # A disabled account cannot sign in, so it is never blocked. Dropping it here also covers disabled members of a group and users that the policy names directly.
    # The set comes back from the function as a plain array, so it is filtered and not edited.
    $notBlockedIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($TenantUsers | Where-Object { (Get-CAInvProperty $_ 'accountEnabled') -eq $false } | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') }), [System.StringComparer]::OrdinalIgnoreCase)
    # Learn: a policy for users does not apply to the user account of an agent, so it is never blocked either.
    $agentUsers = Get-CAInvAgentUserId
    foreach ($user in $TenantUsers) {
        $userId = [string](Get-CAInvProperty $user 'id' '')
        if ($agentUsers.Contains($userId) -or [string](Get-CAInvProperty $user '@odata.type' '') -eq '#microsoft.graph.agentUser') { [void]$notBlockedIds.Add($userId) }
    }
    $target = @($target | Where-Object { -not $notBlockedIds.Contains([string]$_) })

    $covered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($protection in $Protections) {
        $usersForPolicy = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($protection.AllLicensedUsers) {
            foreach ($user in $TenantUsers) {
                # Get-CAInvProperty returns nothing for an empty array, so 'missing' tells an omitted property from an unlicensed user.
                $licenses = Get-CAInvProperty $user 'assignedLicenses' 'missing'
                if ($licenses -is [string] -and $licenses -eq 'missing') { throw 'The user response omits assignedLicenses needed for all-licensed-users targeting.' }
                if (@($licenses | Where-Object { $_ }).Count -gt 0) { [void]$usersForPolicy.Add([string]$user.id) }
            }
        }
        if ($protection.IncludeGroups.Count -gt 0) {
            $gone = @()
            $members = Read-CAInvIdentityMembership -GroupIds $protection.IncludeGroups -MissingGroupIds ([ref]$gone)
            foreach ($id in $gone) { if ($id -notin $missingGroups) { $missingGroups.Add($id) } }
            foreach ($groupId in $protection.IncludeGroups) {
                if (-not $members.ContainsKey($groupId)) { throw "App protection include group '$groupId' was not measured." }
                foreach ($id in @($members[$groupId])) {
                    if ($knownUsers.Contains([string]$id)) { [void]$usersForPolicy.Add([string]$id) }
                }
            }
        }
        if ($protection.ExcludeGroups.Count -gt 0) {
            $gone = @()
            $members = Read-CAInvIdentityMembership -GroupIds $protection.ExcludeGroups -MissingGroupIds ([ref]$gone)
            foreach ($id in $gone) { if ($id -notin $missingGroups) { $missingGroups.Add($id) } }
            foreach ($groupId in $protection.ExcludeGroups) {
                if (-not $members.ContainsKey($groupId)) { throw "App protection exclusion group '$groupId' was not measured." }
                foreach ($id in @($members[$groupId])) { [void]$usersForPolicy.Remove([string]$id) }
            }
        }
        foreach ($id in $usersForPolicy) { [void]$covered.Add($id) }
    }
    $uncovered = @($target | Where-Object { -not $covered.Contains($_) })
    # The guest/external exclusion removes a user whose guest type it lists (Get-CAInvUserGuestType). For an external
    # user it does so only when it covers all external tenants; with a list of tenants the user's home tenant decides,
    # which is not read, so that user stays undecided.
    $guestAmbiguous = @()
    if ($guestTypes.Count -gt 0 -and $uncovered.Count -gt 0) {
        $kind = [string](Get-CAInvProperty $Policy 'conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind' 'all')
        $allTenants = $kind -in @('all', '')
        $userById = @{}
        foreach ($user in $TenantUsers) { $userById[[string](Get-CAInvProperty $user 'id' '')] = $user }
        $excluded = [System.Collections.Generic.List[string]]::new()
        $undecided = [System.Collections.Generic.List[string]]::new()
        foreach ($id in $uncovered) {
            $user = $userById[[string]$id]
            if (-not $user) { $undecided.Add([string]$id); continue }
            $type = Get-CAInvUserGuestType -User $user
            if (-not $type -or $type -notin $guestTypes) { continue }
            if ($type -eq 'internalGuest' -or $allTenants) { $excluded.Add([string]$id) } else { $undecided.Add([string]$id) }
        }
        $guestAmbiguous = @($undecided)
        $uncovered = @($uncovered | Where-Object { $_ -notin $excluded -and $_ -notin $undecided })
    }
    if ($null -ne $certain) {
        # A gap that is proven without the unread definitions stays; without one they decide.
        $inDoubt = @(@($uncovered) + @($guestAmbiguous) | Where-Object { $_ -and -not $certain.Contains([string]$_) }).Count -gt 0
        $uncovered = @($uncovered | Where-Object { $certain.Contains([string]$_) })
        $guestAmbiguous = @($guestAmbiguous | Where-Object { $certain.Contains([string]$_) })
        if ($uncovered.Count -eq 0 -and $inDoubt) { throw "The definition of role $($doubtRoles[0]) could not be read, so it is not known whether the policy applies to its holders." }
        $target = @($target | Where-Object { $certain.Contains([string]$_) })
    }
    [pscustomobject]@{
        Uncovered=$uncovered; TargetCount=$target.Count
        GuestAmbiguousCount=$guestAmbiguous.Count; MissingGroups=@($missingGroups)
    }
}
