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
        # Beta: only beta returns the device filter of an assignment (Learn, create-policy: a filter limits the policy to managed or unmanaged devices).
        $assignments = @(Read-CAInvGraph "$CollectionUri/$([uri]::EscapeDataString($id))/assignments" -ApiVersion beta)
        $allLicensed = $false
        $filteredAllLicensed = $false
        $includes = [System.Collections.Generic.List[string]]::new()
        $filteredIncludes = [System.Collections.Generic.List[string]]::new()
        $excludes = [System.Collections.Generic.List[string]]::new()
        # Per assignment: a device filter narrows only its own assignment, so a user that only filtered assignments reach is not proven to get app protection.
        foreach ($assignment in $assignments) {
            $target = Get-CAInvProperty $assignment 'target'
            if (-not $target) { throw "An assignment for app protection policy '$id' has no target." }
            $type = ([string](Get-CAInvProperty $target '@odata.type' '')) -replace '^#microsoft\.graph\.', ''
            $groupId = [string](Get-CAInvProperty $target 'groupId' '')
            $filterType = [string](Get-CAInvProperty $target 'deviceAndAppManagementAssignmentFilterType' 'none')
            $hasFilter = ($filterType -in 'include', 'exclude') -and [string](Get-CAInvProperty $target 'deviceAndAppManagementAssignmentFilterId' '')
            switch ($type) {
                'allLicensedUsersAssignmentTarget' { if ($hasFilter) { $filteredAllLicensed = $true } else { $allLicensed = $true } }
                'groupAssignmentTarget' {
                    if (-not $groupId) { throw "An included app protection group on '$id' has no group ID." }
                    if ($hasFilter) { $filteredIncludes.Add($groupId) } else { $includes.Add($groupId) }
                }
                'exclusionGroupAssignmentTarget' {
                    if (-not $groupId) { throw "An excluded app protection group on '$id' has no group ID." }
                    $excludes.Add($groupId)
                }
                default { throw "Unknown app protection assignment target '$type'." }
            }
        }
        $name = [string](Get-CAInvProperty $policy 'displayName' '')
        $hasFiltered = $filteredAllLicensed -or $filteredIncludes.Count -gt 0
        # One row for the assignments without a filter and one for those with a filter. A policy with only filtered ones has no row without.
        if (-not $hasFiltered -or $allLicensed -or $includes.Count -gt 0) {
            $result.Add([pscustomobject]@{
                PolicyId=$id; PolicyName=$name
                AllLicensedUsers=$allLicensed; IncludeGroups=$includes.ToArray(); ExcludeGroups=$excludes.ToArray()
                Filtered=$false
            })
        }
        if ($hasFiltered) {
            $result.Add([pscustomobject]@{
                PolicyId=$id; PolicyName=$name
                AllLicensedUsers=$filteredAllLicensed; IncludeGroups=$filteredIncludes.ToArray(); ExcludeGroups=$excludes.ToArray()
                Filtered=$true
            })
        }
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

function Get-CAInvPolicyAudience {
    <#
    .SYNOPSIS
    The enabled users a policy applies to, and those of whom that is not certain, with the rule of the coverage checks (Test-CAInvUserInScope).
    .DESCRIPTION
    A group or role that cannot be read makes only the users uncertain whom it can include or exclude.
    .OUTPUTS
    Certain (user ids), Maybe (user id -> why it could not be read), Tenant (user ids whose home tenant decides, which is
    not read), Unread (why the included users are not complete, or '') and MissingGroups (groups that no longer exist).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $TenantUsers
    )
    Write-CAInvTrace 'helper Get-CAInvPolicyAudience'
    if ($TenantUsers.Count -eq 0) { throw 'The tenant user population is empty or unavailable.' }
    $guestKnown = @('none', 'internalGuest', 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider')
    foreach ($side in 'include', 'exclude') {
        $types = @(([string](Get-CAInvProperty $Policy "conditions.users.$($side)GuestsOrExternalUsers.guestOrExternalUserTypes" '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($types | Where-Object { $_ -notin $guestKnown }) { throw "Unknown guest or external user type in '$($types -join ',')'." }
    }
    $groups = @{}
    $roles = @{}
    $scope = ConvertTo-CAInvUserScope -Policy $Policy -Groups $groups -Roles $roles
    # Learn: a policy for users does not apply to the user account of an agent. A disabled account cannot sign in, so it is never blocked.
    $agentUsers = Get-CAInvAgentUserId
    $known = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $certain = [System.Collections.Generic.List[string]]::new()
    $tenant = [System.Collections.Generic.List[string]]::new()
    $maybe = @{}
    foreach ($user in $TenantUsers) {
        $id = [string](Get-CAInvProperty $user 'id' '')
        if (-not $id) { throw 'The tenant user population contains a row without an ID.' }
        if (-not $known.Add($id)) { continue }
        if ((Get-CAInvProperty $user 'accountEnabled') -eq $false -or $agentUsers.Contains($id) -or [string](Get-CAInvProperty $user '@odata.type' '') -eq '#microsoft.graph.agentUser') { continue }
        $state = Test-CAInvUserInScope -Scope $scope -UserId $id -GuestType (Get-CAInvUserGuestType -User $user) -Groups $groups -Roles $roles
        if ($state.State -eq 'Covered') { $certain.Add($id); continue }
        if ($state.State -ne 'Unknown') { continue }
        # What could not be read goes first: the home tenant only decides when everything else is known.
        $why = @(foreach ($groupId in @($scope.IncludeGroups + $scope.ExcludeGroups)) { if ($groups[$groupId].Error) { $groups[$groupId].Error } }
            foreach ($roleId in @($scope.IncludeRoles + $scope.ExcludeRoles)) {
                if ($roles[$roleId].Error) { "The holders of role $roleId could not be read: $($roles[$roleId].Error)" }
                elseif ($roles[$roleId].Doubt -and $roles[$roleId].Set.Contains($id)) { "The definition of role $roleId could not be read, so it is not known whether the policy applies to its holders." }
            }) | Select-Object -First 1
        if ($why) { $maybe[$id] = [string]$why } else { $tenant.Add($id) }
    }
    $lost = @($scope.IncludeUsers | Where-Object { -not $known.Contains($_) -and -not $scope.ExcludeUsers.Contains($_) })
    [pscustomobject]@{
        Certain = $certain.ToArray(); Maybe = $maybe; Tenant = $tenant.ToArray()
        Unread = $(if ($lost.Count -gt 0) { "Included user '$($lost[0])' did not resolve in the tenant population." } else { '' })
        MissingGroups = @(@($scope.IncludeGroups + $scope.ExcludeGroups) | Where-Object { $groups[$_].Gone } | Select-Object -Unique)
    }
}

function Test-CAInvAppProtectionAudience {
    <#
    .SYNOPSIS
    Which users of a policy that requires app protection are outside every assigned app protection policy.
    .DESCRIPTION
    Learn (app protection, user requirements): a user needs a license for Microsoft Intune, so nobody without one is covered.
    A user counts as uncovered only when the policy certainly applies and no app protection policy can cover the user, also
    when a group or role could not be read. When nobody is proven to be uncovered and something that could not be read may
    hide a gap, the function throws. Otherwise Unread says what was not checked.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Policy,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Protections,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $TenantUsers,
        # The result of Get-CAInvPolicyAudience, when the caller already has it.
        [object] $Audience
    )
    Write-CAInvTrace 'helper Test-CAInvAppProtectionAudience'
    if (-not $Audience) { $Audience = Get-CAInvPolicyAudience -Policy $Policy -TenantUsers $TenantUsers }
    $missingGroups = [System.Collections.Generic.List[string]]::new([string[]]@($Audience.MissingGroups))
    # Users that an app protection policy certainly covers, and users that one may cover when a group could not be read.
    $covered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # Users whom an assignment certainly reaches, with or without a license.
    $reached = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $perhaps = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $groupError = ''
    # The plans that hold Intune per license, as Get-CAInvLicense counts them. A license that the tenant does not list proves nothing.
    $intune = @{}
    $names = @((Read-CAInvConfig -Name 'sku-license-map').capabilities.IntunePlan1.servicePlanNames)
    foreach ($sku in @(Read-CAInvGraph -Uri 'subscribedSkus')) {
        $usable = [string](Get-CAInvProperty $sku 'capabilityStatus' '') -notin 'Suspended', 'Deleted', 'LockedOut'
        $intune[[string]$sku.skuId] = @(if ($usable) { Get-CAInvProperty $sku 'servicePlans' @() | Where-Object { [string]$_.servicePlanName -in $names } | ForEach-Object { [string]$_.servicePlanId } })
    }
    $licenseMissing = $false
    $unlicensed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($user in $TenantUsers) {
        # Get-CAInvProperty returns nothing for an empty array, so 'missing' tells an omitted property from an unlicensed user.
        $licenses = Get-CAInvProperty $user 'assignedLicenses' 'missing'
        if ($licenses -is [string] -and $licenses -eq 'missing') { $licenseMissing = $true; continue }
        $holds = @($licenses | Where-Object { $_ } | Where-Object {
                $id = [string](Get-CAInvProperty $_ 'skuId' '')
                $off = @(Get-CAInvProperty $_ 'disabledPlans' @())
                -not $intune.ContainsKey($id) -or @($intune[$id] | Where-Object { $_ -notin $off }).Count -gt 0
            }).Count -gt 0
        if (-not $holds) { [void]$unlicensed.Add([string]$user.id) }
    }
    foreach ($protection in $Protections) {
        $sure = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $wide = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($protection.AllLicensedUsers) {
            if ($licenseMissing) { throw 'The user response omits assignedLicenses needed for all-licensed-users targeting.' }
            foreach ($user in $TenantUsers) { [void]$sure.Add([string]$user.id) }
        }
        $excludeUnread = $false
        $includeUnread = $false
        $out = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($side in 'IncludeGroups', 'ExcludeGroups') {
            foreach ($groupId in @($protection.$side | Where-Object { $_ })) {
                try { $members = Get-CAInvGroupMemberSet -GroupId $groupId }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    if (-not $groupError) { $groupError = [string]$_.Exception.Message }
                    if ($side -eq 'IncludeGroups') { $includeUnread = $true } else { $excludeUnread = $true }
                    continue
                }
                if ($members.Gone -and $groupId -notin $missingGroups) { $missingGroups.Add($groupId) }
                if ($side -eq 'IncludeGroups') { $sure.UnionWith($members.Ids) } else { $out.UnionWith($members.Ids) }
            }
        }
        $wide.UnionWith($sure)
        # An unread included group can hold everyone; an unread excluded group can take everyone out.
        if ($includeUnread) { foreach ($user in $TenantUsers) { [void]$wide.Add([string]$user.id) } }
        if ($excludeUnread) { $sure.Clear() }
        $sure.ExceptWith($out)
        $reached.UnionWith($sure)
        $out.UnionWith($unlicensed)
        $sure.ExceptWith($out)
        $wide.ExceptWith($out)
        $covered.UnionWith($sure)
        $perhaps.UnionWith($wide)
    }
    $uncovered = @($Audience.Certain | Where-Object { -not $perhaps.Contains($_) })
    $guestAmbiguous = @($Audience.Tenant | Where-Object { -not $covered.Contains($_) })
    # A gap that is proven stays; without one, what could not be read decides.
    $unread = [string]$Audience.Unread
    foreach ($id in $Audience.Maybe.Keys) { if (-not $covered.Contains($id)) { $unread = [string]$Audience.Maybe[$id]; break } }
    if (-not $unread -and $groupError -and @(@($Audience.Certain) + @($Audience.Tenant) | Where-Object { $_ -and $perhaps.Contains($_) -and -not $covered.Contains($_) }).Count -gt 0) { $unread = $groupError }
    if ($uncovered.Count -eq 0 -and $unread) { throw $unread }
    [pscustomobject]@{
        Uncovered = $uncovered; TargetCount = @($Audience.Certain).Count; Unread = $unread
        Unlicensed = @($uncovered | Where-Object { $unlicensed.Contains($_) })
        Unassigned = @($uncovered | Where-Object { -not $reached.Contains($_) })
        GuestAmbiguousCount = $guestAmbiguous.Count; MissingGroups = @($missingGroups)
        Nobody = @($Audience.Certain).Count + @($Audience.Tenant).Count + $Audience.Maybe.Count -eq 0
    }
}
