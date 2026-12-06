function Get-CaiUserIdSet {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $TenantUsers,
        [string[]] $IncludeUsers = @(),
        [string[]] $IncludeGroups = @(),
        [string[]] $ExcludeUsers = @(),
        [string[]] $ExcludeGroups = @(),
        [string[]] $IncludeRoles = @(),
        [string[]] $ExcludeRoles = @(),
        [switch] $AllUsers,
        [System.Collections.Generic.List[string]] $MissingGroups,
        [System.Collections.Generic.HashSet[string]] $KnownUserIds
    )
    if ($IncludeRoles.Count -gt 0 -or $ExcludeRoles.Count -gt 0) {
        throw 'Role-based targeting cannot be expanded to user IDs.'
    }
    if ($IncludeUsers -contains 'GuestsOrExternalUsers') {
        throw 'Guest/external-user targeting cannot be resolved completely from the available audience.'
    }
    if ($IncludeUsers -contains 'None') { throw 'A Conditional Access include scope uses the None marker.' }
    if ($TenantUsers.Count -eq 0) { throw 'The tenant user population is empty or unavailable.' }
    if ($null -ne $KnownUserIds) {
        $knownUsers = $KnownUserIds
    }
    else {
        $knownUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    if ($knownUsers.Count -eq 0) {
        foreach ($user in $TenantUsers) {
            $id = [string](Get-CaiProperty $user 'id' '')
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
    if ($IncludeGroups.Count -gt 0) {
        $gone = @()
        $members = Read-CaiIdentityMembership -GroupIds $IncludeGroups -MissingGroupIds ([ref]$gone)
        foreach ($id in $gone) { if ($null -ne $MissingGroups -and $id -notin $MissingGroups) { $MissingGroups.Add($id) } }
        foreach ($groupId in $IncludeGroups) {
            if (-not $members.ContainsKey($groupId)) { throw "Included group '$groupId' was not measured." }
            foreach ($id in @($members[$groupId])) {
                if ($knownUsers.Contains([string]$id)) { [void]$target.Add([string]$id) }
            }
        }
    }
    $includedAnything = $AllUsers -or $IncludeUsers.Count -gt 0 -or $IncludeGroups.Count -gt 0
    if ($target.Count -eq 0 -and -not $includedAnything) { throw 'The included user audience could not be resolved.' }
    foreach ($id in $ExcludeUsers) { [void]$target.Remove([string]$id) }
    if ($ExcludeGroups.Count -gt 0) {
        $gone = @()
        $members = Read-CaiIdentityMembership -GroupIds $ExcludeGroups -MissingGroupIds ([ref]$gone)
        foreach ($id in $gone) { if ($null -ne $MissingGroups -and $id -notin $MissingGroups) { $MissingGroups.Add($id) } }
        foreach ($groupId in $ExcludeGroups) {
            if (-not $members.ContainsKey($groupId)) { throw "Excluded group '$groupId' was not measured." }
            foreach ($id in @($members[$groupId])) { [void]$target.Remove([string]$id) }
        }
    }
    return $target
}

function Get-CaiAppProtectionTargets {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $CollectionUri)
    $policies = @(Read-CaiGraph $CollectionUri)
    $result = [System.Collections.Generic.List[object]]::new()
    foreach ($policy in $policies) {
        $assigned = Get-CaiProperty $policy 'isAssigned'
        if ($assigned -isnot [bool]) { throw "App protection policy '$($policy.id)' has no assignment state." }
        if (-not $assigned) { continue }
        $id = [string](Get-CaiProperty $policy 'id' '')
        if (-not $id) { throw 'An assigned app protection policy has no ID.' }
        $assignments = @(Read-CaiGraph "$CollectionUri/$([uri]::EscapeDataString($id))/assignments")
        $allLicensed = $false
        $includes = [System.Collections.Generic.List[string]]::new()
        $excludes = [System.Collections.Generic.List[string]]::new()
        foreach ($assignment in $assignments) {
            $target = Get-CaiProperty $assignment 'target'
            if (-not $target) { throw "An assignment for app protection policy '$id' has no target." }
            $type = ([string](Get-CaiProperty $target '@odata.type' '')) -replace '^#microsoft\.graph\.', ''
            $groupId = [string](Get-CaiProperty $target 'groupId' '')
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
            PolicyId=$id; PolicyName=[string](Get-CaiProperty $policy 'displayName' '')
            AllLicensedUsers=$allLicensed; IncludeGroups=$includes.ToArray(); ExcludeGroups=$excludes.ToArray()
        })
    }
    return $result.ToArray()
}

function Get-CaiCaMobilePlatforms {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)
    $condition = Get-CaiProperty $Policy 'conditions.platforms'
    $include = @(Get-CaiProperty $condition 'includePlatforms' @())
    $exclude = @(Get-CaiProperty $condition 'excludePlatforms' @())
    $map = @{
        all='all'; windows='windows'; windowsphone='windows'; ios='iOS'; android='Android'; macos='macOS'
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

function Test-CaiAppProtectionAudience {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Policy,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Protections,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $TenantUsers
    )
    $groups = @(Get-CaiProperty $Policy 'conditions.users.includeGroups' @())
    $users = @(Get-CaiProperty $Policy 'conditions.users.includeUsers' @())
    $rolesIn = @(Get-CaiProperty $Policy 'conditions.users.includeRoles' @())
    $rolesOut = @(Get-CaiProperty $Policy 'conditions.users.excludeRoles' @())
    $guestTypes = @(([string](Get-CaiProperty $Policy 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' '')) -split ',' |
        ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
    $guestKnown = @('internalGuest', 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider')
    if ($guestTypes | Where-Object { $_ -notin $guestKnown }) {
        throw "Unknown guest/external-user exclusion type in '$($guestTypes -join ',')'."
    }
    $missingGroups = [System.Collections.Generic.List[string]]::new()
    $knownUsers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $target = Get-CaiUserIdSet -TenantUsers $TenantUsers -IncludeUsers $users -IncludeGroups $groups `
        -ExcludeUsers @(Get-CaiProperty $Policy 'conditions.users.excludeUsers' @()) `
        -ExcludeGroups @(Get-CaiProperty $Policy 'conditions.users.excludeGroups' @()) `
        -IncludeRoles $rolesIn -ExcludeRoles $rolesOut -MissingGroups $missingGroups -KnownUserIds $knownUsers

    $covered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($protection in $Protections) {
        $usersForPolicy = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($protection.AllLicensedUsers) {
            foreach ($user in $TenantUsers) {
                $licenses = Get-CaiProperty $user 'assignedLicenses'
                if ($null -eq $licenses) { throw 'The user response omits assignedLicenses needed for all-licensed-users targeting.' }
                if (@($licenses).Count -gt 0) { [void]$usersForPolicy.Add([string]$user.id) }
            }
        }
        if ($protection.IncludeGroups.Count -gt 0) {
            $gone = @()
            $members = Read-CaiIdentityMembership -GroupIds $protection.IncludeGroups -MissingGroupIds ([ref]$gone)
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
            $members = Read-CaiIdentityMembership -GroupIds $protection.ExcludeGroups -MissingGroupIds ([ref]$gone)
            foreach ($id in $gone) { if ($id -notin $missingGroups) { $missingGroups.Add($id) } }
            foreach ($groupId in $protection.ExcludeGroups) {
                if (-not $members.ContainsKey($groupId)) { throw "App protection exclusion group '$groupId' was not measured." }
                foreach ($id in @($members[$groupId])) { [void]$usersForPolicy.Remove([string]$id) }
            }
        }
        foreach ($id in $usersForPolicy) { [void]$covered.Add($id) }
    }
    $uncovered = @($target | Where-Object { -not $covered.Contains($_) })
    # The guest/external exclusion removes users the user list cannot always classify (userType Guest vs Member), so those are reported apart.
    $guestAmbiguous = @()
    if ($guestTypes.Count -gt 0 -and $uncovered.Count -gt 0) {
        $typeById = @{}
        foreach ($user in $TenantUsers) { $typeById[[string]$user.id] = [string](Get-CaiProperty $user 'userType' '') }
        $memberExternal = ($guestTypes | Where-Object { $_ -in @('b2bCollaborationMember', 'b2bDirectConnectUser') }).Count -gt 0
        $guestAmbiguous = @($uncovered | Where-Object { $typeById[$_] -eq 'Guest' -or $memberExternal -or -not $typeById[$_] })
        $uncovered = @($uncovered | Where-Object { $_ -notin $guestAmbiguous })
    }
    [pscustomobject]@{
        Uncovered=$uncovered; TargetCount=$target.Count
        GuestAmbiguousCount=$guestAmbiguous.Count; MissingGroups=@($missingGroups)
        HasRoleTarget=($rolesIn.Count -gt 0 -or $rolesOut.Count -gt 0)
    }
}
