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
    no risk, platform, location, device, client app or authentication flow condition narrows it
    (Get-CAInvPolicyNarrowing). Selecting every
    risk level, as Microsoft's Zero Trust policy does, does not narrow it. Which grant control counts is up to
    the caller, so this returns every enabled policy that reaches a type, whatever it requires.
    This judges a guest type as a whole, for the types that have no user object in the tenant (B2B direct connect,
    service provider and other external users). Types with user objects are judged per user (Get-CAInvUserCoverage).
    .OUTPUTS
    One object per policy and type: Policy, Type and Gaps (the reasons; none when nothing narrows it).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Policies,
        [Parameter(Mandatory)] [string[]] $Types
    )
    # Types that can be limited to specific external tenants.
    $tenantScoped = @('b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'serviceProvider')
    foreach ($policy in @($Policies | Where-Object { $_ })) {
        if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { continue }
        $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
        if (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) -contains 'GuestsOrExternalUsers') { continue }
        $includeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
        $includeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all')
        $excludeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
        $excludeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all')
        $everyone = $include -contains 'All' -or $include -contains 'GuestsOrExternalUsers'
        if (-not $everyone -and $includeTypes.Count -eq 0) { continue }

        $why = [System.Collections.Generic.List[string]]::new()
        $target = Get-CAInvPolicyTarget -Policy $policy
        if (-not $target.All -or $target.LeavesOut) { $why.Add('not all resources') }
        $groups = [ordered]@{
            'only at some risk levels'                                = @('UserRisk', 'SignInRisk', 'ServicePrincipalRisk', 'InsiderRisk', 'AgentIdRisk')
            'limited by a platform, location or device condition'     = @('Platforms', 'Locations', 'DeviceFilter')
            'only some client apps, such as legacy clients'           = @('ClientApps')
            'only some authentication flows, such as device code flow' = @('AuthenticationFlows')
        }
        $limits = @(Get-CAInvPolicyNarrowing -Policy $policy)
        $narrowing = @($limits | ForEach-Object Condition)
        foreach ($reason in $groups.Keys) {
            if (@($groups[$reason] | Where-Object { $_ -in $narrowing }).Count -gt 0) { $why.Add($reason) }
        }
        # Any other condition limits the policy too, also one that this table does not name.
        $named = @($groups.Values | ForEach-Object { $_ })
        foreach ($limit in @($limits | Where-Object { $_.Condition -notin $named })) { $why.Add("limited by $($limit.Label)") }

        foreach ($type in $Types) {
            if (-not $everyone -and $type -notin $includeTypes) { continue }
            if ($type -in $excludeTypes -and $excludeKind -eq 'all') { continue }
            $gaps = [System.Collections.Generic.List[string]]::new()
            foreach ($reason in $why) { $gaps.Add($reason) }
            if (-not $everyone -and $includeKind -ne 'all' -and $type -in $tenantScoped) { $gaps.Add('only specific tenants') }
            if ($type -in $excludeTypes) { $gaps.Add('some tenants excluded') }
            [pscustomobject]@{ Policy = $policy; Type = $type; Gaps = $gaps.ToArray() }
        }
    }
}

function Get-CAInvGuestMfaCoverage {
    <#
    .SYNOPSIS
    Adds up per guest type which policies cover it fully and which only partly.
    .DESCRIPTION
    -Entries are the reach objects from Get-CAInvGuestPolicyReach for the policies whose grant control counts,
    each with the control's own reasons added to Gaps. An entry without gaps covers its type fully. So do two entries with
    only the client apps as a gap, when one is for browsers and the other for mobile apps and desktop clients.
    .OUTPUTS
    Full (type -> policy names), Partial (type -> 'name (reasons)') and Used (the distinct policies).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Entries,
        [Parameter(Mandatory)] [string[]] $Types
    )
    Write-CAInvTrace 'helper Get-CAInvGuestMfaCoverage'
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
    foreach ($type in @($Types | Where-Object { $full[$_].Count -eq 0 })) {
        $byClient = ConvertTo-CAInvClientAppMap -Policies @($Entries | Where-Object { $_ -and $_.Type -eq $type -and (@($_.Gaps | Where-Object { $_ }) -join ';') -eq 'only some client apps, such as legacy clients' } | ForEach-Object Policy)
        if ($byClient.browser.Count -gt 0 -and $byClient.apps.Count -gt 0) { $full[$type].Add("$([string]$byClient.browser[0].displayName) and $([string]$byClient.apps[0].displayName)") }
    }
    [pscustomobject]@{ Full = $full; Partial = $partial; Used = $used.ToArray() }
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

function Get-CAInvGuestTypeRow {
    <#
    .SYNOPSIS
    One finding row per guest type, in the columns of Get-CAInvUserCoverage -GuestTypeColumn: Guest type, User,
    Result and Why.
    .DESCRIPTION
    A type in -PolicyTypes has no user objects and is judged as a whole from -Coverage (Get-CAInvGuestMfaCoverage).
    Any other type sums up -UserCoverage for its users in -Users: how many are covered, and by which policies.
    -Notes adds a Note column.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string[]] $Types,
        [AllowEmptyCollection()] [string[]] $PolicyTypes = @(),
        [Parameter(Mandatory)] [object] $Coverage,
        [Parameter(Mandatory)] [object] $UserCoverage,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Users,
        [hashtable] $Notes = @{}
    )
    $names = Get-CAInvGuestTypeNames
    foreach ($type in $Types) {
        $row = [ordered]@{ 'Guest type' = $names[$type] }
        if ($type -in $PolicyTypes) {
            $covered = $Coverage.Full[$type].Count -gt 0
            $row['User'] = 'No user objects; judged per guest type'
            $row['Result'] = if ($covered) { 'Covered' } else { 'Not covered' }
            $row['Why'] = if ($covered) { 'Covered by ' + ($Coverage.Full[$type] -join ', ') } elseif ($Coverage.Partial[$type].Count -gt 0) { 'Only partly: ' + ($Coverage.Partial[$type] -join ', ') } else { 'No policy' }
        }
        else {
            $ids = @($Users | Where-Object { $_ -and (Get-CAInvUserGuestType -User $_) -eq $type } | ForEach-Object { [string]$_.id })
            $by = @($ids | Where-Object { $UserCoverage.FirstCover.ContainsKey($_) } | ForEach-Object { [string]$UserCoverage.FirstCover[$_].displayName } | Sort-Object -Unique)
            $coveredCount = @($ids | Where-Object { $UserCoverage.FirstCover.ContainsKey($_) }).Count
            $allowed = @($UserCoverage.Allowed | Where-Object GuestType -eq $type).Count
            $row['User'] = if ($ids.Count -eq 0) { 'No users of this type' } else { "$coveredCount of $(Format-CAInvCount $ids.Count 'user') covered$(if ($allowed -gt 0) { ", $allowed allowed" })" }
            $row['Result'] = if (@($UserCoverage.Uncovered | Where-Object GuestType -eq $type).Count -gt 0) { 'Not covered' }
                elseif (@($UserCoverage.Unknown | Where-Object GuestType -eq $type).Count -gt 0) { 'Unknown' } else { 'Covered' }
            $row['Why'] = if ($by.Count -gt 0) { 'Covered by ' + ($by -join ', ') } elseif ($ids.Count -eq 0) { 'Nothing to cover' } elseif ($row['Result'] -eq 'Unknown') { 'See the users below' } else { 'No policy covers these users' }
        }
        if ($Notes.Count -gt 0) { $row['Note'] = [string]$Notes[$type] }
        [pscustomobject]$row
    }
}
