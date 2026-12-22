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
        [AllowEmptyCollection()] [string[]] $AcceptedApplication = @()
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
        $narrowing = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow DeviceFilter, Platforms)
        if ((Test-CAInvPolicyBlocks $policy) -and $narrowing.Count -gt 0) { continue }
        $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
        $all = $include -contains 'All'
        $reach = (Get-CAInvUnmanagedDeviceReach -Policy $policy).Reach
        $reason = if (-not (Test-CAInvPolicyEnabled $policy)) { 'report-only or off' }
            elseif (-not (Test-CAInvPolicyModernClients -Policy $policy -IgnoreAuthenticationFlows)) { 'not for modern clients' }
            elseif ($reach -eq 'None') { 'the device filter leaves unregistered devices out' }
            elseif ($narrowing.Count -gt 0) { "narrowed by $(@($narrowing | ForEach-Object Label) -join ', ')" }
            else { '' }
        $byPlatform = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow DeviceFilter | Where-Object Condition -eq 'Platforms').Count -gt 0
        $excluded = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ -and $_ -notin $allowed })
        $candidates.Add([pscustomobject]@{
                Policy = $policy; Reason = $reason; Proven = $reach -eq 'All'; AllResources = $all; ByPlatform = $byPlatform
                # Plain policies count on their own; the others only as part of a set of slices.
                Plain = $all -and -not $byPlatform -and $excluded.Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $policy)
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
        [AllowEmptyCollection()] [AllowNull()] [string[]] $IgnoreRoleId = @(),
        [AllowEmptyCollection()] [AllowNull()] [string[]] $UnreadRoleId = @(),
        [object] $Accepted
    )
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceCoverage'
    $acceptedApps = @(if ($Accepted) { $Accepted.Names })
    $leaveOut = @(Get-CAInvLearnAppExclusion) + $acceptedApps
    $sorted = Get-CAInvManagedDevicePolicy -Policies $Policies -AcceptedApplication $acceptedApps
    $countable = @($sorted.Candidates | Where-Object { -not $_.Reason })
    $proven = @($countable | Where-Object Proven)
    $judge = @($countable | Where-Object { -not $_.Proven })

    function Get-Set($Items) {
        $limited = @($Items | Where-Object ByPlatform).Count -gt 0
        $missing = @()
        $slices = @(Get-CAInvPolicySlice -Policies @($Items | ForEach-Object Policy) -Platform:$limited -Application -IgnoreApplication $leaveOut -Missing ([ref]$missing))
        [pscustomobject]@{
            Policies = @($Items | Where-Object Plain | ForEach-Object Policy)
            Slices   = $slices
            Narrowed = @(if ($slices.Count -eq 0) { $Items | Where-Object { $_.ByPlatform -and $_.AllResources } | ForEach-Object Policy })
            Missing  = @($missing)
        }
    }
    function Get-Coverage($Set) {
        Get-CAInvUserCoverage -Policies $Set.Policies -Slices $Set.Slices -Narrowed $Set.Narrowed -Allow DeviceFilter -Users $Users -Roles $Roles -IgnoreRoleId $IgnoreRoleId -UnreadRoleId $UnreadRoleId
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
                $reason = if ($item.Plain) { '' } elseif ($item.ByPlatform -and $item.AllResources) { 'narrowed by device platforms' } else { 'not all resources' }
                if (@($countable | Where-Object AllResources).Count -eq 0) { $reason = 'not all resources' }
            }
            if ($reason) { [pscustomobject]@{ Policy = $item.Policy; Reason = $reason } }
        })
    $leftOut = @($notCounted | ForEach-Object Policy) + $silent
    # The policies to judge that cover someone no proven policy covers: only on those does a Failed result depend.
    $judgeNames = @(if ($verdict -eq 'Failed' -and $coverage -and $judge.Count -gt 0) {
            $judged = @($judge | ForEach-Object Policy | Where-Object { $_ -notin $leftOut })
            $reached = @($Users | Where-Object { $_ -and $coverage.FirstCover.ContainsKey([string]$_.id) -and -not $sure.ContainsKey([string]$_.id) })
            $deciding = (Get-CAInvUserOverlap -First $judged -Second $judged -Users $reached -IgnoreRoleId $IgnoreRoleId -UnreadRoleId $UnreadRoleId).FirstPolicies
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

function Get-CAInvManagedDeviceText {
    <#
    .SYNOPSIS
    The sentences that Device-13 and Device-14 both add: what was not counted and why, and which excluded apps are accepted.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Result)
    Write-CAInvTrace 'helper Get-CAInvManagedDeviceText'
    $text = ''
    # A Failed result can still count policies a person must judge: say that this coverage is not proven.
    $coverage = $Result.Coverage
    if ($Result.Verdict -eq 'Failed' -and $coverage -and $Result.JudgeNames.Count -gt 0 -and $Result.ProvenCovered -ne "$($coverage.Covered) of $($coverage.Total)") {
        $text += " The coverage depends on the device filter of $($Result.JudgeNames -join ', '), which a person must judge; without it $($Result.ProvenCovered) users are proven covered."
    }
    if ($Result.NotCounted.Count -gt 0) {
        $text += " Not counted: $(@($Result.NotCounted | Group-Object Reason | Sort-Object Count -Descending | ForEach-Object { "$(Format-CAInvCount $_.Count 'policy' 'policies') ($($_.Name))" }) -join ', ')."
    }
    $other = $Result.Alternative.Count
    if ($other -gt 0) {
        $text += " $(Format-CAInvCount $other 'policy' 'policies') $(if ($other -eq 1) { 'offers' } else { 'offer' }) another way in, such as MFA or app protection, as an alternative to a managed device; $(if ($other -eq 1) { 'it does' } else { 'they do' }) not count, because the device is then not required."
    }
    "$text$($Result.AcceptedText)"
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
        foreach ($item in $Result.NotCounted) { [pscustomobject]@{ Policy = $item.Policy; Counted = "No, $($item.Reason)" } }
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
            'Proven covered' = "$($Result.ProvenCovered) users"
        }
    }
}
