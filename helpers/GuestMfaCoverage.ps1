function Get-CAInvGuestTypeNames {
    <#
    .SYNOPSIS
    The six guest and external user types of a Conditional Access policy, with the names the portal shows.
    #>
    [CmdletBinding()]
    param()
    [ordered]@{
        b2bCollaborationGuest  = 'B2B collaboration guest users'
        b2bCollaborationMember = 'B2B collaboration member users'
        b2bDirectConnectUser   = 'B2B direct connect users'
        internalGuest          = 'Local guest users'
        serviceProvider        = 'Service provider users'
        otherExternalUser      = 'Other external users'
    }
}

function Get-CAInvGuestPolicyReach {
    <#
    .SYNOPSIS
    Per enabled policy and guest type it reaches: the conditions that keep it from covering that type fully.
    .DESCRIPTION
    A policy reaches a guest type when it includes all users, all guests, or that type, and does not exclude the
    type for all tenants. It covers the type fully when it applies to all resources, all tenants and all sign-ins:
    no risk, platform, location, device, client app or authentication flow condition narrows it. Selecting every
    risk level, as Microsoft's Zero Trust policy does, does not narrow it. Which grant control counts is up to
    the caller, so this returns every enabled policy that reaches a type, whatever it requires.
    -IncludeTargeted also returns policies that target only users, groups or roles, as if they reached every
    type, with Targeted set: they can cover a principal another policy excludes, not the type itself.
    .OUTPUTS
    One object per policy and type: Policy, Type, Gaps (the reasons; none when nothing narrows it) and Targeted.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Policies,
        [Parameter(Mandatory)] [string[]] $Types,
        [switch] $IncludeTargeted
    )
    # Types that can be limited to specific external tenants.
    $tenantScoped = @('b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'serviceProvider')
    $allRisk = @('none', 'low', 'medium', 'high')

    foreach ($policy in @($Policies | Where-Object { $_ })) {
        if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { continue }
        $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
        if (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) -contains 'GuestsOrExternalUsers') { continue }
        $includeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
        $includeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all')
        $excludeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
        $excludeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all')
        $everyone = $include -contains 'All' -or $include -contains 'GuestsOrExternalUsers'
        $targeted = -not $everyone -and $includeTypes.Count -eq 0
        if ($targeted -and -not $IncludeTargeted) { continue }

        $why = [System.Collections.Generic.List[string]]::new()
        $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
        if ($apps -notcontains 'All' -or @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()).Count -gt 0) { $why.Add('not all resources') }
        $signInRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.signInRiskLevels' -Default @())
        $userRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.userRiskLevels' -Default @())
        if (($signInRisk.Count -gt 0 -and @($allRisk | Where-Object { $_ -notin $signInRisk }).Count -gt 0) -or
            ($userRisk.Count -gt 0 -and @($allRisk | Where-Object { $_ -notin $userRisk }).Count -gt 0)) { $why.Add('only at some risk levels') }
        if (@(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.includePlatforms' -Default @()) | Where-Object { $_ -ne 'all' }).Count -gt 0 -or
            @(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.excludePlatforms' -Default @()).Count -gt 0 -or
            @(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.excludeLocations' -Default @()).Count -gt 0 -or
            @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.includeLocations' -Default @()) | Where-Object { $_ -ne 'All' }).Count -gt 0 -or
            [bool](Get-CAInvProperty -InputObject $policy -Path 'conditions.devices.deviceFilter.rule' -Default '')) { $why.Add('limited by a platform, location or device condition') }
        if (-not (Test-CAInvPolicyModernClients -Policy $policy -IgnoreAuthenticationFlows)) { $why.Add('only some client apps, such as legacy clients') }
        if ([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.authenticationFlows.transferMethods' -Default '')) { $why.Add('only some authentication flows, such as device code flow') }

        foreach ($type in $Types) {
            if (-not $everyone -and -not $targeted -and $type -notin $includeTypes) { continue }
            if ($type -in $excludeTypes -and $excludeKind -eq 'all') { continue }
            $gaps = [System.Collections.Generic.List[string]]::new()
            foreach ($reason in $why) { $gaps.Add($reason) }
            if (-not $everyone -and -not $targeted -and $includeKind -ne 'all' -and $type -in $tenantScoped) { $gaps.Add('only specific tenants') }
            if ($type -in $excludeTypes) { $gaps.Add('some tenants excluded') }
            [pscustomobject]@{ Policy = $policy; Type = $type; Gaps = $gaps.ToArray(); Targeted = $targeted }
        }
    }
}

function Get-CAInvGuestMfaCoverage {
    <#
    .SYNOPSIS
    Adds up per guest type which policies cover it fully and which only partly.
    .DESCRIPTION
    -Entries are the reach objects from Get-CAInvGuestPolicyReach for the policies whose grant control counts,
    each with the control's own reasons added to Gaps. An entry without gaps covers its type fully.
    .OUTPUTS
    Full (type -> policy names), Partial (type -> 'name (reasons)') and Used (the distinct policies).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Entries,
        [Parameter(Mandatory)] [string[]] $Types
    )
    $full = @{}; $partial = @{}
    foreach ($type in $Types) { $full[$type] = [System.Collections.Generic.List[string]]::new(); $partial[$type] = [System.Collections.Generic.List[string]]::new() }
    $used = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($entry in @($Entries | Where-Object { $_ })) {
        $name = [string]$entry.Policy.displayName
        $gaps = @($entry.Gaps | Where-Object { $_ })
        if ($gaps.Count -eq 0) { $full[$entry.Type].Add($name) } else { $partial[$entry.Type].Add("$name ($($gaps -join '; '))") }
        $key = [string]$entry.Policy.id
        if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $used.Add($entry.Policy) }
    }
    [pscustomobject]@{ Full = $full; Partial = $partial; Used = $used.ToArray() }
}

function Get-CAInvGuestCoverageRows {
    <#
    .SYNOPSIS
    One finding row per guest type: Covered or Not covered, with the policies that cover it or what falls short.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Coverage,
        [Parameter(Mandatory)] [string[]] $Types,
        [hashtable] $Notes = @{}
    )
    $names = Get-CAInvGuestTypeNames
    @($Types | ForEach-Object {
        $covered = $Coverage.Full[$_].Count -gt 0
        $row = [ordered]@{
            'Guest type' = $names[$_]
            Result       = $(if ($covered) { 'Covered' } else { 'Not covered' })
            'Covered by' = $(if ($covered) { $Coverage.Full[$_] -join ', ' } elseif ($Coverage.Partial[$_].Count -gt 0) { 'Only partly: ' + ($Coverage.Partial[$_] -join ', ') } else { 'No policy' })
        }
        if ($Notes.Count -gt 0) { $row['Note'] = [string]$Notes[$_] }
        [pscustomobject]$row
    })
}

function Format-CAInvGuestTypeList {
    # "A", "A and B" or "A, B and C", with the portal names of the guest types.
    [CmdletBinding()]
    param([string[]] $Types)
    $names = Get-CAInvGuestTypeNames
    # Portal names start with a capital ('Local guest users'); mid-sentence only 'B2B' keeps it.
    $list = @($Types | ForEach-Object { $names[$_] })
    for ($i = 1; $i -lt $list.Count; $i++) { if ($list[$i] -notlike 'B2B*') { $list[$i] = $list[$i].Substring(0, 1).ToLower() + $list[$i].Substring(1) } }
    if ($list.Count -le 1) { return ($list -join '') }
    (@($list[0..($list.Count - 2)]) -join ', ') + ' and ' + $list[-1]
}

function Get-CAInvGuestExclusionCoverage {
    <#
    .SYNOPSIS
    Get-CAInvExclusionCoverage per guest type, over the policies that cover that type fully.
    .DESCRIPTION
    -Entries come from Get-CAInvGuestPolicyReach -IncludeTargeted, filtered on the check's grant control. Every
    policy that covers a type fully reaches every user of that type, so each one counts as broad for it. A
    principal one of them excludes needs an emergency account, another of them, or a targeted policy without
    gaps that includes it. Only guests and external users matter: an excluded user who is not one, or a group
    without one, is fine.
    .OUTPUTS
    Verdict (the worst over the types), Rows (distinct), Summary and Expected of the worst type, Note, and
    PerType (type -> the Get-CAInvExclusionCoverage result).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Entries,
        [Parameter(Mandatory)] [string[]] $Types,
        [hashtable] $Membership = @{}
    )
    $perType = [ordered]@{}
    $guestCache = @{}
    foreach ($type in $Types) {
        $complete = @($Entries | Where-Object { $_ -and $_.Type -eq $type -and @($_.Gaps | Where-Object { $_ }).Count -eq 0 })
        $full = @($complete | Where-Object { -not $_.Targeted } | ForEach-Object Policy)
        if ($full.Count -eq 0) { continue }
        $perType[$type] = Get-CAInvExclusionCoverage -Policies @($complete | ForEach-Object Policy) -Broad $full -Membership $Membership -GuestsOnly -GuestCache $guestCache
    }
    $results = @($perType.Values)
    $worst = @($results | Where-Object Verdict -eq 'Failed') + @($results | Where-Object Verdict -eq 'Investigate')
    $rows = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($row in @($results | ForEach-Object { $_.Rows })) {
        $key = "$($row.Principal)|$($row.Type)|$($row.'Excluded from')|$($row.'Compensated by')"
        if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $rows.Add($row) }
    }
    $count = $rows.Count
    [pscustomobject]@{
        Verdict  = if ($worst.Count -gt 0) { $worst[0].Verdict } else { 'Passed' }
        Rows     = $rows.ToArray()
        Summary  = if ($worst.Count -gt 0) { $worst[0].Summary } else { '' }
        Note     = if ($worst.Count -eq 0 -and $count -gt 0) { " $(Format-CAInvCount $count 'exclusion') $(if ($count -eq 1) { 'is allowed or' } else { 'are allowed or' }) covered by another policy that covers the same guest type." } else { '' }
        Expected = 'Every user, group or role excluded from a policy that covers a guest type is a configured emergency account (or a group of only emergency accounts), the Directory Synchronization Accounts role, or is included, and not excluded, by another enabled policy that covers the same guest type.'
        PerType  = $perType
    }
}

function Add-CAInvGuestExclusionColumn {
    # Adds 'Exclusions' to the guest type rows: per type, each excluded principal and why that is fine.
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Rows,
        [Parameter(Mandatory)] [object] $Exclusions,
        [Parameter(Mandatory)] [string[]] $Types
    )
    if ($Exclusions.Rows.Count -eq 0) { return $Rows }
    for ($i = 0; $i -lt $Types.Count -and $i -lt $Rows.Count; $i++) {
        $result = $Exclusions.PerType[$Types[$i]]
        $text = if ($result) { @($result.Rows | ForEach-Object { "$($_.Principal) ($($_.Type.ToLower()), excluded from '$($_.'Excluded from')'): $($_.'Compensated by')" }) -join '; ' } else { '' }
        $Rows[$i] | Add-Member -NotePropertyName 'Exclusions' -NotePropertyValue $text -Force
    }
    $Rows
}
