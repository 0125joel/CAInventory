function Get-CAInvManagedDevicePolicy {
    <#
    .SYNOPSIS
    Sorts the Conditional Access policies by whether they can count as "a managed device is required".
    .DESCRIPTION
    A candidate keeps unmanaged devices out (Test-CAInvPolicyKeepsUnmanagedOut). A candidate that blocks is only looked at
    when nothing but a device filter or platforms narrows it: other blocks, such as by country, are not about devices.
    A policy for single applications is a candidate too, for the slices per resource.
    .OUTPUTS
    Candidates (Policy, Reason it cannot count or '', Proven, AllResources, ByPlatform, Plain) and Alternative (enabled
    policies where a managed device is only one of the ways in).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [AllowEmptyCollection()] [string[]] $AcceptedApplication = @(),
        # Browser and apps policies count together, per client app group (Device-14).
        [switch] $ClientApp
    )
    Write-CAInvTrace 'helper Get-CAInvManagedDevicePolicy'
    $allowed = @(Get-CAInvLearnAppExclusion) + $AcceptedApplication
    $candidates = [System.Collections.Generic.List[object]]::new()
    $alternative = [System.Collections.Generic.List[object]]::new()
    foreach ($policy in @($Policies | Where-Object { $_ } | Sort-Object { [string]$_.displayName })) {
        if (-not (Test-CAInvPolicyKeepsUnmanagedOut $policy)) {
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            if ((Test-CAInvPolicyEnabled $policy) -and ($controls -contains 'compliantDevice' -or $controls -contains 'domainJoinedDevice')) { $alternative.Add($policy) }
            continue
        }
        $clientTypes = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
        # With -ClientApp a policy for only browsers, or only apps, is a candidate: the slices decide whether the two together cover every client.
        $byClient = $ClientApp -and $clientTypes.Count -gt 0 -and 'all' -notin $clientTypes -and -not ('browser' -in $clientTypes -and 'mobileAppsAndDesktopClients' -in $clientTypes)
        $allow = @('DeviceFilter', 'Platforms') + @(if ($ClientApp) { 'ClientApps' })
        $narrowing = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow $allow)
        if ((Test-CAInvPolicyBlocks $policy) -and $narrowing.Count -gt 0) { continue }
        $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
        $all = $include -contains 'All'
        $reach = (Get-CAInvUnmanagedDeviceReach -Policy $policy).Reach
        $modern = if ($ClientApp) { $clientTypes.Count -eq 0 -or 'all' -in $clientTypes -or 'browser' -in $clientTypes -or 'mobileAppsAndDesktopClients' -in $clientTypes } else { Test-CAInvPolicyModernClients -Policy $policy -IgnoreAuthenticationFlows }
        $reason = if (-not (Test-CAInvPolicyEnabled $policy)) { 'report-only or off' }
            elseif (-not $modern) { 'not for modern clients' }
            elseif ($reach -eq 'None') { 'the device filter leaves unregistered devices out' }
            elseif ($narrowing.Count -gt 0) { "narrowed by $(@($narrowing | ForEach-Object Label) -join ', ')" }
            else { '' }
        $byPlatform = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow DeviceFilter | Where-Object Condition -eq 'Platforms').Count -gt 0
        $excluded = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ -and $_ -notin $allowed })
        $candidates.Add([pscustomobject]@{
                Policy = $policy; Reason = $reason; Proven = $reach -eq 'All'; AllResources = $all; ByPlatform = $byPlatform; ByClient = $byClient
                # Plain policies count on their own; the others only as part of a set of slices.
                Plain = $all -and -not $byPlatform -and -not $byClient -and $excluded.Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $policy)
            })
    }
    [pscustomobject]@{ Candidates = @($candidates); Alternative = @($alternative) }
}

function Get-CAInvManagedDeviceCoverage {
    <#
    .SYNOPSIS
    Whether every user in -Users needs a compliant or hybrid joined device, or is blocked, for all resources.
    .DESCRIPTION
    Shared by MP.CA.Inv.Device-13 and Device-14. Coverage is measured first with the policies that apply to every
    unmanaged device (Proven), and, when that does not pass, again with those whose device filter a person must judge.
    Policies limited to device platforms count together when no platform is left out. An application that a policy
    excludes must be covered by another counted policy, and a policy for single applications can do that. The exceptions are
    the applications that Microsoft Learn recommends to exclude and those in -Accepted (Get-CAInvAcceptedFinding).
    .OUTPUTS
    Verdict (Passed, Failed, Skipped or Investigate), Coverage (Get-CAInvUserCoverage, $null without a policy for all
    resources), ProvenCovered ('3 of 5'), JudgeNames, Counted, Judge, NotCounted (Policy, Reason), MissingSlices,
    OpenSlices (what every policy that may count leaves open, for every user), Alternative,
    HasCounted (a policy counts for at least one resource) and AcceptedText (Get-CAInvAcceptedAppText).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Users,
        [hashtable] $Roles = @{},
        [object] $Accepted,
        # Device-14: browser and apps policies count together (V19).
        [switch] $ClientApp
    )
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceCoverage'
    $acceptedApps = @(if ($Accepted) { $Accepted.Names })
    $leaveOut = @(Get-CAInvLearnAppExclusion) + $acceptedApps
    $sorted = Get-CAInvManagedDevicePolicy -Policies $Policies -AcceptedApplication $acceptedApps -ClientApp:$ClientApp
    $countable = @($sorted.Candidates | Where-Object { -not $_.Reason })
    $proven = @($countable | Where-Object Proven)
    $judge = @($countable | Where-Object { -not $_.Proven })

    function Get-Set($Items) {
        $limited = @($Items | Where-Object ByPlatform).Count -gt 0
        $clientLimited = @($Items | Where-Object ByClient).Count -gt 0
        $missing = @()
        $slices = @(Get-CAInvPolicySlice -Policies @($Items | ForEach-Object Policy) -Platform:$limited -ClientApp:$clientLimited -Application -IgnoreApplication $leaveOut -Missing ([ref]$missing))
        [pscustomobject]@{
            Policies = @($Items | Where-Object Plain | ForEach-Object Policy)
            Slices   = $slices
            Narrowed = @(if ($slices.Count -eq 0) { $Items | Where-Object { ($_.ByPlatform -or $_.ByClient) -and $_.AllResources } | ForEach-Object Policy })
            Missing  = @($missing)
        }
    }
    function Get-Coverage($Set) {
        Get-CAInvUserCoverage -Policies $Set.Policies -Slices $Set.Slices -Narrowed $Set.Narrowed -Allow DeviceFilter -Users $Users -Roles $Roles
    }

    $verdict = 'Failed'
    $coverage = $null
    $provenCovered = ''
    $missingSlices = @()
    $used = @()
    # Without a policy for all resources nothing can cover anyone, so the users do not matter.
    if (@($countable | Where-Object AllResources).Count -gt 0) {
        $first = Get-Set $proven
        $coverage = Get-Coverage $first
        $provenCovered = "$($coverage.Covered) of $($coverage.Total)"
        $sure = $coverage.FirstCover
        $verdict = $coverage.Verdict
        $missingSlices = $first.Missing
        $used = @($first.Policies) + @($first.Slices | ForEach-Object Policies)
        if ($verdict -ne 'Passed' -and $judge.Count -gt 0) {
            $second = Get-Set $countable
            $again = Get-Coverage $second
            $missingSlices = $second.Missing
            if ($again.Verdict -eq 'Passed') { $verdict = 'Investigate' }
            else { $verdict = $again.Verdict; $coverage = $again }
        }
    }
    # A policy takes part when it counts on its own or is in a slice, with the policies to judge included.
    $whole = Get-Set $countable
    $used += @($whole.Policies) + @($whole.Slices | ForEach-Object Policies)
    if (-not $coverage) { $missingSlices = $whole.Missing }
    # A block for single applications that adds nothing is not about devices, so it is not named.
    $silent = @($sorted.Candidates | Where-Object {
            $_.Policy -notin $used -and -not $_.AllResources -and (Test-CAInvPolicyBlocks $_.Policy) -and
            -not (Get-CAInvProperty -InputObject $_.Policy -Path 'conditions.devices.deviceFilter.rule' -Default '')
        } | ForEach-Object Policy)
    $notCounted = @(foreach ($item in @($sorted.Candidates | Where-Object { $_.Policy -notin $silent })) {
            $reason = $item.Reason
            if (-not $reason -and $item.Policy -notin $used) {
                $reason = if ($item.Plain) { '' } elseif ($item.ByPlatform -and $item.AllResources) { 'narrowed by device platforms' } elseif ($item.ByClient -and $item.AllResources) { 'narrowed by client apps' } else { 'not all resources' }
                if (@($countable | Where-Object AllResources).Count -eq 0 -and $reason -ne 'narrowed by client apps') { $reason = 'not all resources' }
            }
            if ($reason) { [pscustomobject]@{ Policy = $item.Policy; Reason = $reason } }
        })
    $leftOut = @($notCounted | ForEach-Object Policy) + $silent
    # The policies to judge that cover someone no proven policy covers: only on those does a Failed result depend.
    $judgeNames = @(if ($verdict -eq 'Failed' -and $coverage -and $judge.Count -gt 0) {
            $judged = @($judge | ForEach-Object Policy | Where-Object { $_ -notin $leftOut })
            $reached = @($Users | Where-Object { $_ -and $coverage.FirstCover.ContainsKey([string]$_.id) -and -not $sure.ContainsKey([string]$_.id) })
            $deciding = (Get-CAInvUserOverlap -First $judged -Second $judged -Users $reached).FirstPolicies
            $judged | Where-Object { $_ -in $deciding } | ForEach-Object { "'$($_.displayName)'" }
        })
    [pscustomobject]@{
        Verdict       = $verdict
        Coverage      = $coverage
        ProvenCovered = $provenCovered
        JudgeNames    = $judgeNames
        Counted       = @($proven | Where-Object { $_.Policy -notin $leftOut } | ForEach-Object Policy)
        Judge         = @($judge | Where-Object { $_.Policy -notin $leftOut } | ForEach-Object Policy)
        NotCounted    = $notCounted
        MissingSlices = @($missingSlices)
        OpenSlices    = @($whole.Missing)
        Alternative   = @($sorted.Alternative)
        HasCounted    = $countable.Count -gt 0
        AcceptedText  = if ($Accepted) { Get-CAInvAcceptedAppText -Policies @($countable | Where-Object { $_.Policy -notin $leftOut } | ForEach-Object Policy) -Accepted $Accepted -Recommended @(Get-CAInvLearnAppExclusion) } else { '' }
    }
}

function Get-CAInvManagedDeviceRow {
    <#
    .SYNOPSIS
    Table rows with each policy about managed devices and whether it counts.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Result)
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceRow'
    $items = @(
        foreach ($policy in $Result.Counted) { [pscustomobject]@{ Policy = $policy; Counted = 'Yes' } }
        foreach ($policy in $Result.Judge) { [pscustomobject]@{ Policy = $policy; Counted = 'To judge, the device filter' } }
        foreach ($item in $Result.NotCounted) {
            # A policy that is not on can have a second reason, which matters before someone switches it on.
            $labels = @(if ($item.Reason -eq 'report-only or off') { Get-CAInvPolicyNarrowing -Policy $item.Policy -Allow DeviceFilter | ForEach-Object Label })
            [pscustomobject]@{ Policy = $item.Policy; Counted = "No, $($item.Reason)$(if ($labels.Count -gt 0) { ", and narrowed by $($labels -join ', ')" })" }
        }
        foreach ($policy in $Result.Alternative) { [pscustomobject]@{ Policy = $policy; Counted = 'No, a managed device is only one of the ways in' } }
    )
    foreach ($item in $items) {
        $row = Get-CAInvPolicyRow -Policy $item.Policy
        [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $item.Counted }
    }
}

function Get-CAInvManagedDeviceJudgeRow {
    <#
    .SYNOPSIS
    Table rows for the policies whose device filter a person must judge.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Result)
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceJudgeRow'
    foreach ($policy in $Result.Judge) {
        $row = Get-CAInvPolicyRow -Policy $policy
        $reach = Get-CAInvUnmanagedDeviceReach -Policy $policy
        [pscustomobject]@{
            Policy = $row.Policy; State = $row.State
            'Device filter' = "$($reach.Mode): $($reach.Rule)"
            'To judge' = if ($reach.Reach -eq 'Part') { 'Unregistered ones, not every registered one' } else { 'Cannot be told from the rule' }
            'Proven covered' = $Result.ProvenCovered
        }
    }
}

function Get-CAInvManagedDeviceFact {
    <#
    .SYNOPSIS
    The facts that fit no table: coverage that depends on a device filter, and excluded apps that are accepted.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Result)
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceFact'
    $fact = [ordered]@{}
    $coverage = $Result.Coverage
    if ($Result.Verdict -eq 'Failed' -and $coverage -and $Result.JudgeNames.Count -gt 0 -and $Result.ProvenCovered -ne "$($coverage.Covered) of $($coverage.Total)") {
        $fact['Depends on a device filter'] = "$($Result.JudgeNames -join ', '). Without $(if ($Result.JudgeNames.Count -eq 1) { 'it' } else { 'them' }) $($Result.ProvenCovered) are covered."
    }
    if ($Result.AcceptedText) { $fact['Accepted apps'] = $Result.AcceptedText.Trim() }
    $fact
}

function ConvertFrom-CAInvOpenSlice {
    <#
    .SYNOPSIS
    The platforms and the resource behind the labels that Get-CAInvPolicySlice gives in -Missing.
    .DESCRIPTION
    A label is a platform, a resource, 'windows, app1' or 'app1 on android, iOS'. -Policies are the policies of the slices:
    a resource is one that they exclude, an app of a group that they exclude, or one of the two fixed names of
    Get-CAInvPolicySlice.
    .OUTPUTS
    Label, Platform (empty for every platform), Resource (empty for every resource) and IsApp.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Label,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies
    )
    Write-CAInvTrace 'helper ConvertFrom-CAInvOpenSlice'
    $excluded = @($Policies | Where-Object { $_ } | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() } | Where-Object { $_ } | Select-Object -Unique)
    # The name in the label, and the resource it stands for.
    $known = [ordered]@{}
    foreach ($name in @('all other resources', 'apps matched by an application filter') + $excluded) { $known[[string]$name] = [string]$name }
    # With more than one filter, the label holds the rule as well.
    foreach ($policy in @($Policies | Where-Object { Test-CAInvPolicyFiltersAppsOut $_ })) { $known["apps matched by an application filter ($(([string]$policy.conditions.applications.applicationFilter.rule).Trim()))"] = 'apps matched by an application filter' }
    foreach ($app in @($excluded | ForEach-Object { Get-CAInvApplicationMember -Group $_ } | Select-Object -Unique)) { $known[(Format-CAInvSharedApplication -Application $app -Excluded $excluded)] = $app }
    $ignoreCase = [System.StringComparison]::OrdinalIgnoreCase
    foreach ($text in @($Label | Where-Object { $_ })) {
        $resource = ''
        $platform = @($text)
        foreach ($name in $known.Keys) {
            if ($text -eq $name) { $resource = $known[$name]; $platform = @(); break }
            if ($text.StartsWith("$name on ", $ignoreCase)) { $resource = $known[$name]; $platform = @($text.Substring($name.Length + 4) -split ', '); break }
            if ($text.EndsWith(", $name", $ignoreCase)) { $resource = $known[$name]; $platform = @($text.Substring(0, $text.Length - $name.Length - 2)); break }
        }
        [pscustomobject]@{ Label = $text; Platform = $platform; Resource = [string]$resource; IsApp = $resource -and $resource -ne 'all other resources' }
    }
}

function Get-CAInvOpenAppPolicy {
    <#
    .SYNOPSIS
    The policies that leave an application of ConvertFrom-CAInvOpenSlice open, on the platforms where it is open.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Slice,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies
    )
    Write-CAInvTrace 'helper Get-CAInvOpenAppPolicy'
    $map = ConvertTo-CAInvPlatformMap -Policies $Policies
    foreach ($policy in @($Policies | Where-Object { $_ })) {
        $excluded = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @())
        $filtered = Test-CAInvPolicyFiltersAppsOut $policy
        $hit = @($Slice | Where-Object {
                $item = $_
                # Leaving a group of apps out leaves this app out as well.
                $names = @($item.Resource) + @(Get-CAInvApplicationGroup -Application $item.Resource)
                $item.IsApp -and (@($names | Where-Object { $_ -in $excluded }).Count -gt 0 -or ($filtered -and $item.Resource -eq 'apps matched by an application filter')) -and
                ($item.Platform.Count -eq 0 -or @($item.Platform | Where-Object { @($map[$_]) -contains $policy }).Count -gt 0)
            })
        if ($hit.Count -gt 0) { $policy }
    }
}

function Get-CAInvManagedDeviceWhole {
    <#
    .SYNOPSIS
    The policies for all resources behind a result. With -Open also those that do not count because of what is open.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Result, [switch] $Open)
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceWhole'
    $policies = @($Result.Counted) + @($Result.Judge)
    if ($Open) { $policies += @($Result.NotCounted | Where-Object Reason -in 'not all resources', 'narrowed by device platforms' | ForEach-Object Policy) }
    $policies | Where-Object { $_ -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' }
}

function Set-CAInvManagedDeviceReason {
    <#
    .SYNOPSIS
    Sets Why in the user rows when something is open or policies count per platform: what is open, or who leaves the user out.
    .DESCRIPTION
    Also fills Exclusions of the uncovered users, and adds InPolicy (only what is open keeps the user uncovered) for the
    How to fix text.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [object] $Result)
    Write-CAInvTrace 'helper Set-CAInvManagedDeviceReason'
    if (-not $Result.Coverage -or $Result.Coverage.Uncovered.Count -eq 0) { return }
    $policies = @(Get-CAInvManagedDeviceWhole -Result $Result -Open:($Result.MissingSlices.Count -gt 0))
    $perPlatform = @($policies | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ | Where-Object Condition -eq 'Platforms').Count -gt 0 }).Count -gt 0
    # Two policies that leave out different applications also cover a user only together.
    $perApp = -not $perPlatform -and $Result.MissingSlices.Count -eq 0 -and
        @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ }).Count -gt 0 }).Count -gt 0
    if ($policies.Count -eq 0 -or ($Result.MissingSlices.Count -eq 0 -and -not $perPlatform -and -not $perApp)) { return }
    if (-not $PSCmdlet.ShouldProcess('The user rows', 'Set the reason')) { return }
    $groups = @{}
    $roles = @{}
    $scopes = @(foreach ($policy in $policies) { ConvertTo-CAInvUserScope -Policy $policy -Groups $groups -Roles $roles })
    $map = ConvertTo-CAInvPlatformMap -Policies $policies
    $lackingByState = @{}
    foreach ($item in $Result.Coverage.Uncovered) {
        $type = Get-CAInvUserGuestType -User $item.User
        $states = @(foreach ($scope in $scopes) { [pscustomobject]@{ Scope = $scope; Is = Test-CAInvUserInScope -Scope $scope -UserId $item.Id -GuestType $type -Groups $groups -Roles $roles } })
        # Users with the same states lack the same policies, so that is worked out once.
        $key = @($states.Is.State) -join ','
        if (-not $lackingByState.ContainsKey($key)) {
            $open = @(foreach ($os in $map.Keys) {
                    $here = @($states | Where-Object { @($map[$os]) -contains $_.Scope.Policy })
                    if (@($here | Where-Object { $_.Is.State -eq 'Covered' }).Count -eq 0) { $here }
                })
            $lackingByState[$key] = @(for ($i = 0; $i -lt $states.Count; $i++) { if ($open -contains $states[$i]) { $i } })
        }
        $lacking = @($lackingByState[$key] | ForEach-Object { $states[$_] })
        $inside = @(if ($perApp) { $states | Where-Object { $_.Is.State -eq 'Covered' } | ForEach-Object { "'$($_.Scope.Name)'" } })
        if ($inside.Count -gt 0) { $lacking = @($states | Where-Object { $_.Is.State -ne 'Covered' }) }
        $item | Add-Member -NotePropertyName AppOpenIn -NotePropertyValue $inside -Force
        # A policy for one application is not looked at here, so what the coverage found about it stays.
        $byApp = @($item.Exclusions | Where-Object { $_.Policy -notin @($scopes | ForEach-Object Name) })
        $item.Exclusions = @($lacking | Where-Object { $_.Is.State -eq 'Excluded' } | ForEach-Object { [pscustomobject]@{ Policy = $_.Scope.Name; Via = $_.Is.Via; Id = $_.Is.Id } }) + $byApp
        $item | Add-Member -NotePropertyName InPolicy -NotePropertyValue ($lacking.Count -eq 0 -and $inside.Count -eq 0) -Force
        $item | Add-Member -NotePropertyName NotIncludedBy -NotePropertyValue @(if ($lacking.Count -lt $states.Count -or $item.Exclusions.Count -gt 0) { $lacking | Where-Object { $_.Is.State -eq 'NotIncluded' } | ForEach-Object { "'$($_.Scope.Name)'" } }) -Force
    }

    $exclusions = @($Result.Coverage.Uncovered | ForEach-Object { $_.Exclusions })
    $groupIds = @($exclusions | Where-Object Via -eq 'group' | ForEach-Object Id | Select-Object -Unique)
    $roleIds = @($exclusions | Where-Object Via -eq 'role' | ForEach-Object Id | Select-Object -Unique)
    $groupNames = if ($groupIds.Count -gt 0) { Resolve-CAInvName -Id $groupIds -Max 50 } else { @{} }
    $roleNames = if ($roleIds.Count -gt 0) { Get-CAInvRoleName -Id $roleIds } else { @{} }
    $typeNames = Get-CAInvGuestTypeNames
    $byName = @{}
    foreach ($item in $Result.Coverage.Uncovered) { $byName[(Format-CAInvUserName $item.User)] = $item }
    foreach ($row in @($Result.Coverage.ShortRows | Where-Object Result -eq 'Not covered')) {
        $item = $byName[[string]$row.User]
        if (-not $item) { continue }
        $reasons = @(
            foreach ($exclusion in $item.Exclusions) {
                $name = switch ($exclusion.Via) { 'group' { [string]$groupNames[$exclusion.Id] } 'role' { [string]$roleNames[$exclusion.Id] } 'guest type' { [string]$typeNames[$exclusion.Id] } }
                "Excluded by '$($exclusion.Policy)' via $(if ($exclusion.Via -eq 'user') { 'the user' } else { "$($exclusion.Via) $(if ($name) { $name } else { $exclusion.Id })" })"
            }
            if ($item.AppOpenIn.Count -gt 0) { "In $($item.AppOpenIn -join ', '), but an application that it excludes stays open" }
            if ($item.NotIncludedBy.Count -gt 0) { "Not included by $($item.NotIncludedBy -join ', ')" }
            if ($item.InPolicy) { "In a policy, but open to any device: $($Result.MissingSlices -join '; ')" }
        )
        if ($reasons.Count -eq 0) { continue }
        $maybe = if ($row.Why -like '*; may be an emergency account') { '; may be an emergency account' } else { '' }
        $row.Why = "$($reasons -join '; ')$maybe"
    }
}

function Get-CAInvManagedDeviceFix {
    <#
    .SYNOPSIS
    The How to fix text for a managed device check that Failed, for the cause that the result found.
    .DESCRIPTION
    In this order: a policy that would count once it is On, a policy to create, a resource or platform that is open, and
    users that the policies leave out.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $WatchOut,
        # For administrators (Device-13): the same causes, with the administrators as the users of the policy.
        [switch] $Administrator
    )
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceFix'
    $link = [ordered]@{ 'Require device compliance' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-compliance' }
    $who = if ($Administrator) { 'administrators' } else { 'all users' }
    if ($Administrator) { $link = [ordered]@{ 'Require a managed device for administrators' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-alt-admin-device-compliand-hybrid' } }
    $notes = @(Get-CAInvCoverageWatchOut -Coverage $Result.Coverage) + @($WatchOut)
    $behind = @(Get-CAInvManagedDeviceWhole -Result $Result -Open)
    $slices = @(ConvertFrom-CAInvOpenSlice -Label $Result.MissingSlices -Policies $behind)
    $platforms = @($slices | Where-Object { -not $_.IsApp } | ForEach-Object Label)
    $appSlices = @($slices | Where-Object IsApp)
    $apps = @($appSlices | ForEach-Object Resource | Select-Object -Unique)
    # A policy that excludes a resource no other policy covers is not counted, but it is the one to change.
    $whole = @(if ($apps.Count -gt 0) { $behind } else { Get-CAInvManagedDeviceWhole -Result $Result })
    $excluding = @(Get-CAInvOpenAppPolicy -Slice $appSlices -Policies $whole)
    if ($excluding.Count -eq 0) { $excluding = $whole }
    # A policy can leave an app out through a group of apps: name what the policies leave out.
    $leftOut = @($excluding | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() })
    $exclusions = @(foreach ($app in $apps) {
            $names = @(@($app) + @(Get-CAInvApplicationGroup -Application $app) | Where-Object { $_ -in $leftOut })
            if ($names.Count -gt 0) { $names } else { $app }
        }) | Select-Object -Unique
    $appStep = "Open $(Format-CAInvFixName @($excluding | ForEach-Object displayName)) and remove the exclusion of $(Format-CAInvFixName $exclusions), or require a managed device for it in a policy of its own."

    if ($whole.Count -gt 0 -and $platforms.Count -eq 0) {
        # Users who are only kept out by what is open need no step of their own.
        $left = @($Result.Coverage.Uncovered | Where-Object { $_ -and -not (Get-CAInvProperty $_ 'InPolicy' $false) })
        $steps = @(
            if ($apps.Count -gt 0) {
                $appStep
                # The apps of a filter have no id to accept.
                if (@($apps | Where-Object { $_ -ne 'apps matched by an application filter' }).Count -gt 0) { "Must it stay excluded? Then accept it in ``CAInventory.AcceptedFindings`` as ``MP.CA.Inv.$(Get-CAInvCurrentCheckId)|<app id>=yyyy-MM-dd``." }
            }
            if ($left.Count -gt 0) {
                $coverage = $Result.Coverage.PSObject.Copy()
                $coverage.Uncovered = $left
                $coverage.MaybeEmergencyId = @($coverage.MaybeEmergencyId | Where-Object { $_ -in @($left | ForEach-Object Id) })
                if ($Result.MissingSlices.Count -gt 0) {
                    # With an open resource no policy counts yet, so a user has to be in what the policies do cover.
                    $basis = $coverage.Basis.Clone()
                    $map = ConvertTo-CAInvPlatformMap -Policies $whole
                    $basis.Plain = @()
                    $basis.Sliced = @(foreach ($policy in $whole) { ConvertTo-CAInvUserScope -Policy $policy -Groups $basis.Groups -Roles $basis.Roles })
                    $basis.Slices = @(foreach ($os in $map.Keys) { if (@($map[$os]).Count -gt 0) { [pscustomobject]@{ Policies = @($map[$os]) } } })
                    $basis.CoveredUsers = @($Result.Coverage.Uncovered | Where-Object { $_ -notin $left } | Select-Object -First 200 | ForEach-Object User)
                    $coverage.Basis = $basis
                }
                Get-CAInvCoverageStep -Coverage $coverage -ManagedDevice
            }
        )
        $goal = if ($apps.Count -eq 0) { 'bring the users in the table under the policies that already require a managed device.' }
            else { "close the resources that are open to unmanaged devices$(if ($left.Count -gt 0) { ', and bring the users that are left out under the policies' })." }
        $lockout = if ($Administrator -and $left.Count -gt 0) { 'Every administrator needs a compliant or hybrid joined device first, otherwise the policy locks them out.' }
        if ($left.Count -gt 0) { $notes = @(Get-CAInvCoverageWatchOut -Coverage $Result.Coverage -WithStep:(@($coverage.MaybeEmergencyId).Count -gt 0)) + @($WatchOut) }
        return Format-CAInvFix -Goal $goal -Steps $steps -WatchOut (@($lockout) + $notes) -Link $link
    }

    # A report-only or disabled policy that would count on its own once it is On.
    $ready = @(foreach ($item in @($Result.NotCounted | Where-Object Reason -eq 'report-only or off')) {
            $copy = [ordered]@{}
            if ($item.Policy -is [System.Collections.IDictionary]) { foreach ($key in $item.Policy.Keys) { $copy[$key] = $item.Policy[$key] } }
            else { foreach ($property in $item.Policy.PSObject.Properties) { $copy[$property.Name] = $property.Value } }
            $copy['state'] = 'enabled'
            $on = @((Get-CAInvManagedDevicePolicy -Policies @([pscustomobject]$copy)).Candidates)
            if ($on.Count -eq 1 -and -not $on[0].Reason -and $on[0].Plain -and $on[0].Proven -and -not (Test-CAInvPolicyBlocks $item.Policy)) { [string]$item.Policy.displayName }
        })
    # Learn, concept-conditional-access-report-only.
    $prompt = 'A **Report-only** policy that requires a compliant device can prompt macOS, iOS and Android users for a certificate. Microsoft advises excluding those platforms until it is **On**.'
    $enroll = 'Enroll the devices in Intune with a compliance policy per platform, or join them hybrid.'
    if ($ready.Count -gt 0) {
        return Format-CAInvFix -Goal "switch on a policy you already have: $(Format-CAInvFixName $ready)." -Steps @(
            $enroll
            "Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy. Check that it includes every $(if ($Administrator) { 'administrator' } else { 'user who needs a managed device' }). Check that your emergency accounts are excluded."
            'Set it to **Report-only** if it is off, and use **Policy impact** to see who would lose access.'
            'Set it to **On**.'
        ) -WatchOut (@($notes) + $prompt) -Link $link
    }
    $limited = @($Result.NotCounted | Where-Object { $_.Reason -eq 'narrowed by device platforms' -and -not (Test-CAInvPolicyBlocks $_.Policy) } | ForEach-Object { [string]$_.Policy.displayName })
    if ($limited.Count -gt 0) {
        return Format-CAInvFix -Goal 'cover the device platforms that are still open.' -Steps @(
            $enroll
            "Leave $(Format-CAInvFixName $limited) on. Create a second policy for the open platforms ($($platforms -join ', ')) and all resources that requires a managed device or blocks access, or a copy without the **Device platforms** condition."
            if ($apps.Count -gt 0) { $appStep }
            'Leave the new policy in **Report-only** and use **Policy impact** to see who would lose access.'
            'Set the new policy to **On**. Only then turn the old one off, and only if the copy replaces it.'
        ) -WatchOut (@($notes) + $prompt) -Link $link
    }
    $narrowed = @($Result.NotCounted | Where-Object { $_.Reason -like 'narrowed by *' -and -not (Test-CAInvPolicyBlocks $_.Policy) } | ForEach-Object { [string]$_.Policy.displayName })
    Format-CAInvFix -Goal "create a policy that requires a managed device for $who and all resources." -Steps @(
        $enroll
        if ($narrowed.Count -gt 0) { "Leave $(Format-CAInvFixName $narrowed) as $(if ($narrowed.Count -eq 1) { 'it is: it applies' } else { 'they are: they apply' }) to only a part of the sign-ins." }
        'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
        'Leave the policy in **Report-only** and use **Policy impact** to see who would lose access.'
        'Set the policy to **On**.'
    ) -Settings ([ordered]@{
            'Users, include'   = $(if ($Administrator) { 'Directory roles: at least the 14 administrator roles, or a group with your administrators' } else { 'All users' })
            'Users, exclude'   = $(if ($Administrator) { 'Emergency accounts, the role Directory Synchronization Accounts' } else { 'Emergency accounts, guest and external users, the role Directory Synchronization Accounts' })
            'Target resources' = 'All resources'
            'Conditions'       = 'None'
            'Grant'            = 'Require device to be marked as compliant, Require Microsoft Entra hybrid joined device'
            'For multiple controls' = 'Require one of the selected controls'
        }) -WatchOut (@($notes) + $prompt) -Link $link
}
