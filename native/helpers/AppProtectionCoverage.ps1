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
        [switch] $AllUsers
    )
    if ($IncludeRoles.Count -gt 0 -or $ExcludeRoles.Count -gt 0) {
        throw 'Role-based targeting cannot be expanded to user IDs.'
    }
    if ($IncludeUsers -contains 'GuestsOrExternalUsers') {
        throw 'Guest/external-user targeting cannot be resolved completely from the available audience.'
    }
    if ($IncludeUsers -contains 'None') { throw 'A Conditional Access include scope uses the None marker.' }
    if ($TenantUsers.Count -eq 0) { throw 'The tenant user population is empty or unavailable.' }
    $knownUsers = @{}
    foreach ($user in $TenantUsers) {
        $id = [string](Get-CaiProperty $user 'id' '')
        if (-not $id) { throw 'The tenant user population contains a row without an ID.' }
        $knownUsers[$id] = $true
    }
    $target = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($AllUsers -or $IncludeUsers -contains 'All') {
        foreach ($id in $knownUsers.Keys) { [void]$target.Add($id) }
    }
    foreach ($id in $IncludeUsers) {
        if ($id -in @('All', 'None', 'GuestsOrExternalUsers')) { continue }
        if (-not $knownUsers.ContainsKey($id)) { throw "Included user '$id' did not resolve in the tenant population." }
        [void]$target.Add($id)
    }
    if ($IncludeGroups.Count -gt 0) {
        $members = Read-CaiIdentityMembership -GroupIds $IncludeGroups
        foreach ($groupId in $IncludeGroups) {
            if (-not $members.ContainsKey($groupId)) { throw "Included group '$groupId' was not measured." }
            foreach ($id in @($members[$groupId])) {
                if ($knownUsers.ContainsKey([string]$id)) { [void]$target.Add([string]$id) }
            }
        }
    }
    if ($target.Count -eq 0) { throw 'The included user audience could not be resolved.' }
    foreach ($id in $ExcludeUsers) { [void]$target.Remove([string]$id) }
    if ($ExcludeGroups.Count -gt 0) {
        $members = Read-CaiIdentityMembership -GroupIds $ExcludeGroups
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
    $guestExclude = [string](Get-CaiProperty $Policy 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' 'none')
    if (-not [string]::IsNullOrWhiteSpace($guestExclude) -and $guestExclude -ne 'none') {
        throw 'Guest/external-user exclusions cannot be expanded to the measured user population.'
    }
    $target = Get-CaiUserIdSet -TenantUsers $TenantUsers -IncludeUsers $users -IncludeGroups $groups `
        -ExcludeUsers @(Get-CaiProperty $Policy 'conditions.users.excludeUsers' @()) `
        -ExcludeGroups @(Get-CaiProperty $Policy 'conditions.users.excludeGroups' @()) `
        -IncludeRoles $rolesIn -ExcludeRoles $rolesOut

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
            $members = Read-CaiIdentityMembership -GroupIds $protection.IncludeGroups
            foreach ($groupId in $protection.IncludeGroups) {
                if (-not $members.ContainsKey($groupId)) { throw "App protection include group '$groupId' was not measured." }
                foreach ($id in @($members[$groupId])) {
                    if ($id -in @($TenantUsers | ForEach-Object { $_.id })) { [void]$usersForPolicy.Add([string]$id) }
                }
            }
        }
        if ($protection.ExcludeGroups.Count -gt 0) {
            $members = Read-CaiIdentityMembership -GroupIds $protection.ExcludeGroups
            foreach ($groupId in $protection.ExcludeGroups) {
                if (-not $members.ContainsKey($groupId)) { throw "App protection exclusion group '$groupId' was not measured." }
                foreach ($id in @($members[$groupId])) { [void]$usersForPolicy.Remove([string]$id) }
            }
        }
        foreach ($id in $usersForPolicy) { [void]$covered.Add($id) }
    }
    $uncovered = @($target | Where-Object { -not $covered.Contains($_) })
    [pscustomobject]@{
        Uncovered=$uncovered; TargetCount=$target.Count
        HasRoleTarget=($rolesIn.Count -gt 0 -or $rolesOut.Count -gt 0)
    }
}
