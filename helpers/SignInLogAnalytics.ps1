function Read-CAInvImpactNonInteractiveSignIn {
    <#
    .SYNOPSIS
    Returns the non-interactive sign-ins of the last -Days days for the Policy impact page: from Log Analytics when
    the workspace provably holds the whole window, otherwise from Graph exactly as Read-CAInvNonInteractiveSignIn.
    .DESCRIPTION
    Non-interactive sign-ins (token refreshes) are often a hundred times the interactive ones, and Graph serves them
    at 5 requests per 10 seconds: 14 days of a 32-user tenant took over 8 minutes. Log Analytics can group identical
    sign-ins in the query, so the page receives a few thousand rows instead of a hundred thousand.

    Log Analytics is only used when every check in Test-CAInvImpactLogAnalyticsSource passes, and then for the whole
    window: a window is never assembled from both sources. Any doubt (not eligible, a query error, a truncated or
    incomplete answer) reads the whole window from Graph and records why in the read stats
    (Get-CAInvSignInReadStats -Kind NonInteractive: Source, FallbackKind, FallbackReason).

    The Log Analytics rows are condensed: one row per group of sign-ins that are identical in every field the
    impact model reads, with CAInvSignInCount and the newest createdDateTime (see Get-CAInvPolicyImpact). They are
    cached like the Graph read, per run, tenant and window, and are shared and read-only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int] $Days,
        # The end of the window; a parameter so a test can pin it.
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow
    )
    if ($Days -lt 1 -or $Days -gt 30) {
        throw 'CAInventory.ImpactLookbackDays must be between 1 and 30.'
    }
    # The workspace is part of the cache key, so choosing another workspace in the same session reads again.
    $workspaceKey = try { [string](Get-CAInvTarget -ResolveWorkspace).WorkspaceId } catch { '' }
    $cache = Get-CAInvRunStore -Name SignIn
    if (-not $script:CAInvSignInReadStats) { $script:CAInvSignInReadStats = @{} }
    $cached = $cache['NonInteractiveSource']
    $decision = $null
    if ($cached -and $cached.Days -eq $Days -and $cached.WorkspaceKey -eq $workspaceKey) {
        if ($cached.Source -eq 'Log Analytics') {
            $script:CAInvSignInReadStats['NonInteractive'] = $cached.Stats
            return $cached.Rows
        }
        # The decision to use Graph is cached too, so a second call does not query the workspace again.
        $decision = $cached
    }

    if (-not $decision) {
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $read = $null
        $fallback = $null
        try {
            $read = Read-CAInvImpactLogAnalytics -Days $Days -Now $Now
            if (-not $read.Succeeded) { $fallback = $read }
        }
        catch {
            # A bug or an unexpected answer is a reason to use Graph, never a reason to lose the page.
            $fallback = [pscustomobject]@{ FallbackKind = 'Failed'; FallbackReason = $_.Exception.Message; Workspace = $null }
        }
        if (-not $fallback) {
            $read.Stats | Add-Member -NotePropertyName Seconds -NotePropertyValue ([Math]::Round($watch.Elapsed.TotalSeconds, 1)) -Force
            $script:CAInvSignInReadStats['NonInteractive'] = $read.Stats
            # Stored only after every slice was read and proven complete, like the Graph cache.
            Set-CAInvRunStoreEntry -Name SignIn -Key NonInteractiveSource -Value @{
                Days = $Days; WorkspaceKey = $workspaceKey; Source = 'Log Analytics'; Rows = $read.Rows; Stats = $read.Stats
            }
            return $read.Rows
        }
        $decision = @{
            Days = $Days; WorkspaceKey = $workspaceKey; Source = 'Graph'
            FallbackKind = $fallback.FallbackKind; FallbackReason = $fallback.FallbackReason; Workspace = $fallback.Workspace
            LogAnalyticsSeconds = [Math]::Round($watch.Elapsed.TotalSeconds, 1)
        }
        # A failed query is not kept, so the next check asks the workspace again. A NotEligible answer describes the
        # workspace itself and is kept for the run.
        if ($fallback.FallbackKind -ne 'Failed') {
            Set-CAInvRunStoreEntry -Name SignIn -Key NonInteractiveSource -Value $decision
        }
    }

    try { $rows = Read-CAInvNonInteractiveSignIn -Days $Days }
    finally {
        # Also on a failed Graph read, so the page can say both why Log Analytics was not used and what failed.
        $stats = $script:CAInvSignInReadStats['NonInteractive']
        if ($stats) {
            foreach ($pair in @(
                    @('Source', 'Graph'), @('FallbackKind', $decision.FallbackKind), @('FallbackReason', $decision.FallbackReason),
                    @('Workspace', $decision.Workspace), @('LogAnalyticsSeconds', $decision.LogAnalyticsSeconds))) {
                $stats | Add-Member -NotePropertyName $pair[0] -NotePropertyValue $pair[1] -Force
            }
        }
    }
    $rows
}

function Read-CAInvImpactLogAnalytics {
    <#
    .SYNOPSIS
    Checks Log Analytics for the non-interactive impact window and, when it qualifies, reads it as condensed rows.
    .DESCRIPTION
    Returns Succeeded, Rows and Stats, or Succeeded = $false with FallbackKind (NotEligible: the workspace cannot
    prove it holds the window; Failed: it qualified but a query did not return a complete answer) and
    FallbackReason. Never returns part of the window.

    The window is split into slices on hour boundaries so that each slice holds fewer than -RowBudget sign-ins
    (counted by the coverage query). A slice returns at most as many groups as it has sign-ins, so the 500,000
    record limit of the query API cannot be reached unless one hour alone holds more; that is still detected. A
    slice that hits the size or time limit is split in two and read again, down to one hour. Every slice must
    return a total that equals the sum of its groups, computed from the same materialized data, so a dropped row
    anywhere in the query fails the read instead of shrinking a count.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $Days,
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow,
        [ValidateRange(1, 500000)] [int] $RowBudget = 450000,
        # Far below the 200 queries per 30 seconds of the query API; reaching it means the data is not what we think.
        [ValidateRange(1, 1000)] [int] $MaxQueries = 300,
        # The interactive sign-ins from Graph (complete by construction), used to prove the export ran every hour.
        # Read from the run's cache (Read-CAInvSignIn) when not given.
        [AllowNull()] [AllowEmptyCollection()] [object[]] $InteractiveRows
    )
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $end = [datetimeoffset]::FromUnixTimeSeconds($Now.ToUnixTimeSeconds())
    $start = $end.AddDays(-$Days)

    # 1. A workspace is selected (setting, connection, or the only one that receives both sign-in categories).
    $target = try { Get-CAInvTarget -ResolveWorkspace } catch { $null }
    if (-not $target -or -not $target.WorkspaceId) {
        $why = if ($target -and $target.WorkspaceReason) { $target.WorkspaceReason.TrimEnd('.') } else { 'connect Azure, or set CAInventory.WorkspaceId' }
        return New-CAInvImpactFallback NotEligible "no Log Analytics workspace could be used. $why" $null
    }
    # 2. The Entra diagnostic setting sends the non-interactive category to that workspace.
    $window = try { Read-CAInvLogWindow } catch { return New-CAInvImpactFallback NotEligible "the Entra diagnostic settings could not be read ($($_.Exception.Message))" $null }
    if ($window.Source -ne 'Log Analytics' -or -not $window.Workspace) {
        return New-CAInvImpactFallback NotEligible 'no Entra diagnostic setting sends sign-in logs to a Log Analytics workspace' $null
    }
    $workspaceName = ([string]$window.Workspace -split '/')[-1]
    if ('NonInteractiveUserSignInLogs' -notin @($window.Categories)) {
        return New-CAInvImpactFallback NotEligible "the diagnostic setting for workspace $workspaceName does not send NonInteractiveUserSignInLogs" $workspaceName
    }
    # 3a. The table keeps the window and can be queried with summarize (Basic and Auxiliary plans cannot).
    $table = try { Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'AADNonInteractiveUserSignInLogs' } catch {
        return New-CAInvImpactFallback NotEligible "the AADNonInteractiveUserSignInLogs table could not be read ($($_.Exception.Message))" $workspaceName
    }
    if ($table.Plan -and $table.Plan -ne 'Analytics') {
        return New-CAInvImpactFallback NotEligible "the AADNonInteractiveUserSignInLogs table is on the $($table.Plan) plan, which cannot run this query" $workspaceName
    }
    if ($table.Retention -lt $Days) {
        return New-CAInvImpactFallback NotEligible "the AADNonInteractiveUserSignInLogs table keeps $($table.Retention) days, shorter than the $Days-day window" $workspaceName
    }

    $budget = @{ Sent = [System.Collections.Generic.Queue[datetime]]::new(); Count = 0; Max = $MaxQueries }

    # 3b. Coverage from the data itself: hourly counts from two days before the window, so the oldest record shows
    # whether the table reaches back to the window start, and the skew between TimeGenerated (which the slice
    # queries prefilter on, for speed) and CreatedDateTime (which they select on, as Graph does) is measured.
    $from = $start.ToString($format, $culture)
    $coverageQuery = @"
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= datetime($from) - 2d
| where CreatedDateTime >= datetime($from) - 2d
| summarize Rows = count(), Earliest = min(CreatedDateTime), Latest = max(CreatedDateTime), MaxSkewSeconds = max(abs(datetime_diff('second', TimeGenerated, CreatedDateTime))) by Hour = bin_at(CreatedDateTime, 1h, datetime($from))
"@
    $coverage = try { Invoke-CAInvImpactQuery -Query $coverageQuery -Budget $budget } catch {
        $kind = if ($_.FullyQualifiedErrorId -like 'CAInvNotConnectedLogAnalytics*') { 'NotEligible' } else { 'Failed' }
        return New-CAInvImpactFallback $kind "the coverage query failed ($($_.Exception.Message))" $workspaceName
    }
    $hours = @{}
    $earliestAll = $null; $earliest = $null; $latest = $null; $skew = 0
    foreach ($row in $coverage) {
        $hour = ConvertTo-CAInvUtcDate $row.Hour
        $first = ConvertTo-CAInvUtcDate $row.Earliest
        $last = ConvertTo-CAInvUtcDate $row.Latest
        $count = 0L
        if ($null -eq $hour -or $null -eq $first -or $null -eq $last -or -not [long]::TryParse([string]$row.Rows, [ref]$count)) {
            return New-CAInvImpactFallback Failed 'the coverage query returned a row without hour, count or dates' $workspaceName
        }
        if ($null -ne $row.MaxSkewSeconds -and [double]$row.MaxSkewSeconds -gt $skew) { $skew = [double]$row.MaxSkewSeconds }
        if ($null -eq $earliestAll -or $first -lt $earliestAll) { $earliestAll = $first }
        if ($hour -lt $start.UtcDateTime) { continue }
        $index = [int][Math]::Floor(($hour - $start.UtcDateTime).TotalHours)
        $hours[$index] = $count + [long]$hours[$index]
        if ($null -eq $earliest -or $first -lt $earliest) { $earliest = $first }
        if ($null -eq $latest -or $last -gt $latest) { $latest = $last }
    }
    if ($null -eq $latest) {
        return New-CAInvImpactFallback NotEligible "workspace $workspaceName holds no non-interactive sign-ins in the window" $workspaceName
    }
    # The same one-day tolerance the page uses for AvailableFrom: a quiet first hour is not missing data.
    if (($earliestAll - $start.UtcDateTime).TotalDays -gt 1) {
        return New-CAInvImpactFallback NotEligible "workspace $workspaceName holds non-interactive sign-ins only from $($earliestAll.ToString('yyyy-MM-dd HH:mm', $culture)) UTC, after the window start" $workspaceName
    }
    if ($skew -gt 86400) {
        return New-CAInvImpactFallback NotEligible "TimeGenerated and CreatedDateTime differ by more than a day in workspace $workspaceName" $workspaceName
    }
    # The newest record is the real end of the window; a day without any means the export is behind or stopped.
    if (($end.UtcDateTime - $latest).TotalHours -gt 24) {
        return New-CAInvImpactFallback NotEligible "the newest non-interactive sign-in in workspace $workspaceName is from $($latest.ToString('yyyy-MM-dd HH:mm', $culture)) UTC" $workspaceName
    }
    # An hour gap inside a day: every hour in which Graph has successful interactive sign-ins must have
    # non-interactive ones in the workspace too, because a successful interactive sign-in is followed by token
    # requests for the apps it opens. A failed one (a wrong password, a blocked or interrupted sign-in, a password
    # spray at night) gets no tokens, so it proves nothing and is not counted. An hour without any means the export
    # may have stopped, and the read falls back to Graph. The last two hours are not checked: Log Analytics
    # ingestion runs minutes to hours behind (Learn, data ingestion time).
    if (-not $PSBoundParameters.ContainsKey('InteractiveRows')) {
        $InteractiveRows = try { @(Read-CAInvSignIn) } catch {
            return New-CAInvImpactFallback NotEligible "the interactive sign-ins, needed to prove the export ran every hour, could not be read ($($_.Exception.Message))" $workspaceName
        }
    }
    $checkUntil = $end.UtcDateTime.AddHours(-2)
    $graphHours = @{}
    foreach ($signIn in @($InteractiveRows)) {
        if ($null -eq $signIn) { continue }
        $status = $signIn.status
        if ($null -eq $status -or [string]$status.errorCode -ne '0') { continue }
        # A condensed Graph row lists the time of each of its sign-ins; any other row has only its own time.
        $times = $signIn.PSObject.Properties['CAInvTimes']
        $moments = if ($times) { foreach ($ticks in $times.Value) { [datetime]::new($ticks, [System.DateTimeKind]::Utc) } } else { ConvertTo-CAInvUtcDate $signIn.createdDateTime }
        foreach ($when in $moments) {
            if ($null -eq $when -or $when -lt $start.UtcDateTime -or $when -ge $checkUntil) { continue }
            $hourIndex = [int][Math]::Floor(($when - $start.UtcDateTime).TotalHours)
            $graphHours[$hourIndex] = 1 + [int]$graphHours[$hourIndex]
        }
    }
    foreach ($index in @($graphHours.Keys | Sort-Object)) {
        if ([long]$hours[$index] -eq 0) {
            $hourText = $start.AddHours($index).ToString('yyyy-MM-dd HH:mm', $culture)
            return New-CAInvImpactFallback NotEligible "workspace $workspaceName has no non-interactive sign-ins in the hour from $hourText UTC, while Graph has $($graphHours[$index]) successful interactive ones then, so a gap in the export cannot be ruled out" $workspaceName
        }
    }
    # A day without a single token refresh does not happen in a tenant with users; it means the export stopped.
    for ($day = 0; $day -lt $Days; $day++) {
        $sum = 0L
        for ($h = $day * 24; $h -lt ($day + 1) * 24; $h++) { $sum += [long]$hours[$h] }
        if ($sum -eq 0) {
            return New-CAInvImpactFallback NotEligible "workspace $workspaceName has no non-interactive sign-ins on $($start.AddDays($day).ToString('yyyy-MM-dd', $culture)), so a gap in the export cannot be ruled out" $workspaceName
        }
    }

    # 4. Slices: consecutive hours with fewer than RowBudget sign-ins together. Hours after the window end (rows
    # logged while reading) fall in the last slice, which is open-ended like the newest Graph slice.
    $lastHour = $Days * 24 - 1
    foreach ($key in @($hours.Keys)) { if ($key -gt $lastHour) { $hours[$lastHour] = [long]$hours[$lastHour] + [long]$hours[$key] } }
    $pending = [System.Collections.Generic.Stack[object]]::new()
    $slices = [System.Collections.Generic.List[object]]::new()
    $first = 0; $sum = 0L
    for ($h = 0; $h -le $lastHour; $h++) {
        $n = [long]$hours[$h]
        if ($h -gt $first -and $sum + $n -ge $RowBudget) { $slices.Add(@($first, ($h - 1))); $first = $h; $sum = 0L }
        $sum += $n
    }
    $slices.Add(@($first, $lastHour))
    for ($i = $slices.Count - 1; $i -ge 0; $i--) { $pending.Push($slices[$i]) }

    $notApplied = (@(Get-CAInvImpactNotAppliedResult) | ForEach-Object { '"' + $_ + '"' }) -join ', '
    $groups = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $separator = [string][char]0x1F
    $total = 0L; $queryRows = 0L; $splits = 0; $read = 0
    while ($pending.Count -gt 0) {
        $slice = $pending.Pop()
        $sliceFrom = $start.AddHours($slice[0])
        $sliceTo = if ($slice[1] -ge $lastHour) { $null } else { $start.AddHours($slice[1] + 1) }
        $query = New-CAInvImpactSignInQuery -From $sliceFrom -To $sliceTo -NotApplied $notApplied
        $rows = $null
        try { $rows = Invoke-CAInvImpactQuery -Query $query -Budget $budget }
        catch {
            $message = $_.Exception.Message
            # Only the limits of a single query are worth a smaller slice; any other error would fail again.
            $limit = $message -match 'E_QUERY_RESULT_SET_TOO_LARGE|PartialError|exceeded|too large|time ?out|timed out|E_RUNAWAY_QUERY|LowMemory|memory'
            if ($limit -and $slice[1] -gt $slice[0]) {
                $middle = $slice[0] + [int][Math]::Floor(($slice[1] - $slice[0]) / 2)
                $pending.Push(@(($middle + 1), $slice[1]))
                $pending.Push(@($slice[0], $middle))
                $splits++
                continue
            }
            return New-CAInvImpactFallback Failed "the query for $($sliceFrom.ToString($format, $culture)) failed ($message)" $workspaceName
        }
        # The record limit truncates silently in some clients; an answer at the limit is never trusted.
        if ($rows.Count -ge 500000) { return New-CAInvImpactFallback Failed "the query for $($sliceFrom.ToString($format, $culture)) returned $($rows.Count) rows, the query API limit" $workspaceName }
        $read++
        $queryRows += $rows.Count
        $totalRows = @($rows | Where-Object { $_.RowKind -eq 'total' })
        if ($totalRows.Count -ne 1) { return New-CAInvImpactFallback Failed 'a slice query returned no total row' $workspaceName }
        $sliceTotal = [long]$totalRows[0].SignInCount
        $sliceSum = 0L
        foreach ($row in $rows) {
            if ($row.RowKind -ne 'group') { continue }
            $count = 0L
            if (-not [long]::TryParse([string]$row.SignInCount, [ref]$count) -or $count -lt 1) { return New-CAInvImpactFallback Failed 'a group row has no valid SignInCount' $workspaceName }
            $sliceSum += $count
            # Every column the query grouped by, so groups from different slices merge only when truly identical.
            $key = [string]::Join($separator, [string[]]@($row.UserId, $row.UserPrincipalName, $row.AppDisplayName, $row.ResourceDisplayName,
                    $row.ClientAppUsed, $row.DeviceOS, $row.DeviceCompliant, $row.DeviceTrust, $row.Country, $row.FailureReason, $row.ErrorCode, $row.TokenCode, $row.Had, $row.Policies))
            $seen = ConvertTo-CAInvUtcDate $row.LastSeen
            $group = $null
            if ($groups.TryGetValue($key, [ref]$group)) {
                $group.Count += $count
                if ($null -ne $seen -and ($null -eq $group.LastSeen -or $seen -gt $group.LastSeen)) { $group.LastSeen = $seen }
            }
            else { $groups[$key] = @{ Row = $row; Count = $count; LastSeen = $seen } }
        }
        if ($sliceSum -ne $sliceTotal) {
            return New-CAInvImpactFallback Failed "a slice query grouped $sliceSum of $sliceTotal sign-ins" $workspaceName
        }
        $total += $sliceTotal
    }

    $converted = ConvertFrom-CAInvImpactSignInGroup -Group $groups.Values
    $stats = [pscustomobject]@{
        Kind          = 'NonInteractive'
        EventType     = 'nonInteractiveUser'
        Source        = 'Log Analytics'
        Workspace     = $workspaceName
        Days          = $Days
        From          = $start
        To            = $end
        Earliest      = $earliest
        Latest        = $latest
        Rows          = $total
        GroupedRows   = $converted.Count
        QueryRows     = $queryRows
        Queries       = $budget.Count
        Slices        = $read
        Splits        = $splits
        Retention     = $table.Retention
        ReadAt        = [datetime]::UtcNow
        Succeeded     = $true
        Error         = $null
        FallbackKind  = $null
        FallbackReason = $null
    }
    [pscustomobject]@{ Succeeded = $true; Rows = $converted; Stats = $stats }
}

function New-CAInvImpactFallback {
    # The answer of Read-CAInvImpactLogAnalytics when Graph has to be used: NotEligible or Failed, and why.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)] [ValidateSet('NotEligible', 'Failed')] [string] $Kind,
        [Parameter(Mandatory, Position = 1)] [string] $Reason,
        [Parameter(Position = 2)] [AllowNull()] [string] $Workspace
    )
    [pscustomobject]@{ Succeeded = $false; FallbackKind = $Kind; FallbackReason = $Reason; Workspace = $(if ($Workspace) { $Workspace } else { $null }) }
}

function Invoke-CAInvImpactQuery {
    <#
    .SYNOPSIS
    Sends one Log Analytics query for the impact read, within the query budget of -Budget.
    .DESCRIPTION
    The query API allows 200 queries per 30 seconds per user; this keeps at most 150 in any 30 seconds, so a burst
    of split slices never earns a 429 that would end the read. Max caps the whole read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Query, [Parameter(Mandatory)] [hashtable] $Budget)
    if ($Budget.Count -ge $Budget.Max) { throw "more than $($Budget.Max) Log Analytics queries would be needed" }
    $sent = $Budget.Sent
    $limit = if ($Budget.ContainsKey('PerWindow')) { $Budget.PerWindow } else { 150 }
    $seconds = if ($Budget.ContainsKey('WindowSeconds')) { $Budget.WindowSeconds } else { 30 }
    while ($sent.Count -ge $limit) {
        $age = [datetime]::UtcNow - $sent.Peek()
        if ($age.TotalSeconds -ge $seconds) { [void]$sent.Dequeue() }
        else { Start-Sleep -Seconds ([Math]::Max(1, [int][Math]::Ceiling($seconds - $age.TotalSeconds))) }
    }
    $sent.Enqueue([datetime]::UtcNow)
    $Budget.Count++
    # A throttled or briefly unavailable service is asked again: giving up would read the whole window from
    # Graph, which takes most of an hour in a busy tenant. Size and time limits are not retried here; the caller
    # splits the slice for those.
    $retries = if ($Budget.ContainsKey('Retries')) { [int]$Budget.Retries } else { 3 }
    for ($attempt = 0; ; $attempt++) {
        try { return , @(Read-CAInvLogAnalytics -Query $Query) }
        catch {
            $message = [string]$_.Exception.Message
            $status = 0
            $response = $_.Exception.Response
            if ($null -ne $response) { try { $status = [int]$response.StatusCode } catch { $status = 0 } }
            $transient = $status -in @(429, 500, 502, 503, 504) -or ($status -eq 0 -and $message -match '\b(429|502|503|504)\b|TooManyRequests|ServiceUnavailable|BadGateway|GatewayTimeout')
            if (-not $transient -or $attempt -ge $retries) { throw }
            $delay = 5 * [Math]::Pow(2, $attempt)
            if ($null -ne $response) {
                try { $after = $response.Headers.RetryAfter; if ($null -ne $after -and $null -ne $after.Delta) { $delay = [Math]::Ceiling($after.Delta.TotalSeconds) } } catch { }
            }
            Start-Sleep -Seconds ([int][Math]::Min([Math]::Max($delay, 1), 60))
        }
    }
}

function New-CAInvImpactSignInQuery {
    <#
    .SYNOPSIS
    The KQL that condenses the non-interactive sign-ins created in [-From, -To) (open-ended without -To).
    .DESCRIPTION
    Groups sign-ins that are identical in every field Get-CAInvPolicyImpact and Get-CAInvImpactReason read: user,
    app, resource, client app, device OS, compliance and trust type, country, failure reason and error code, token
    protection status code, and
    the applied policy entries (id, result, enforced grant and session controls). Entries that did not apply are
    dropped before grouping, because the model skips them; Had keeps whether the sign-in listed any policy. The
    entries are sorted, so the same set always gives the same key. In this table ConditionalAccessPolicies,
    DeviceDetail, LocationDetails and Status are strings and need todynamic (Learn, AADNonInteractiveUserSignInLogs).
    The base rows are materialized once, so the total row and the groups come from the same data.
    Log Analytics can ingest the same sign-in twice, minutes apart (seen in a test tenant: 3,801 rows for 3,625
    sign-in ids, where Graph returned 3,625). Each id is kept once, its latest ingested version, so the counts match
    Graph.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [datetimeoffset] $From,
        # [object], not [Nullable[datetimeoffset]]: PowerShell unwraps a nullable, so .Value would be $null.
        [AllowNull()] [object] $To,
        [Parameter(Mandatory)] [string] $NotApplied
    )
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $fromText = $From.ToString($format, $culture)
    # TimeGenerated is only a prefilter for speed, padded by two days; CreatedDateTime decides, as in Graph.
    $time = "| where TimeGenerated >= datetime($fromText) - 2d"
    $created = "| where CreatedDateTime >= datetime($fromText)"
    if ($null -ne $To) {
        $toText = ([datetimeoffset]$To).ToString($format, $culture)
        $time += " and TimeGenerated < datetime($toText) + 2d"
        $created += " and CreatedDateTime < datetime($toText)"
    }
    @"
let notApplied = dynamic([$NotApplied]);
let base = materialize(AADNonInteractiveUserSignInLogs
$time
$created
| summarize arg_max(TimeGenerated, *) by Id
| extend CA = todynamic(ConditionalAccessPolicies), D = todynamic(DeviceDetail), L = todynamic(LocationDetails), S = todynamic(Status)
| project CreatedDateTime, UserId, UserPrincipalName, AppDisplayName, ResourceDisplayName, ClientAppUsed,
    DeviceOS = tostring(D.operatingSystem), DeviceCompliant = tostring(D.isCompliant), DeviceTrust = tostring(D.trustType),
    Country = tostring(L.countryOrRegion), FailureReason = coalesce(tostring(S.failureReason), ResultDescription),
    ErrorCode = coalesce(tostring(S.errorCode), ResultType),
    TokenCode = tostring(todynamic(TokenProtectionStatusDetails).signInSessionStatusCode), CA, Had = coalesce(array_length(CA), 0) > 0);
let withPolicies = base
| where Had
| mv-apply e = CA to typeof(dynamic) on (
    where tostring(e.result) !in (notApplied)
    | summarize Entries = make_list(strcat(tostring(e.id), "\t", tostring(e.result), "\t", tostring(e.enforcedGrantControls), "\t", tostring(e.enforcedSessionControls)))
  )
| project-away CA;
let withoutPolicies = base
| where not(Had)
| extend Entries = dynamic([])
| project-away CA;
union withPolicies, withoutPolicies
| extend Policies = strcat_array(array_sort_asc(Entries), "\n")
| summarize SignInCount = count(), LastSeen = max(CreatedDateTime) by UserId, UserPrincipalName, AppDisplayName, ResourceDisplayName, ClientAppUsed, DeviceOS, DeviceCompliant, DeviceTrust, Country, FailureReason, ErrorCode, TokenCode, Had, Policies
| extend RowKind = "group"
| union (base | summarize SignInCount = count(), LastSeen = max(CreatedDateTime) | extend RowKind = "total")
"@
}

function ConvertFrom-CAInvImpactSignInGroup {
    <#
    .SYNOPSIS
    Turns condensed Log Analytics groups into rows shaped like a Graph sign-in, with CAInvSignInCount.
    .DESCRIPTION
    Each -Group is @{ Row; Count; LastSeen } (merged across slices). createdDateTime is the newest sign-in of the
    group, cut to whole seconds as Graph returns it. deviceDetail and location are always objects, as Graph always
    returns them. Rows are returned newest first, the order the Graph read has.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Group)
    $entryCache = @{}
    $rows = foreach ($item in $Group) {
        $row = $item.Row
        $policies = [string]$row.Policies
        $entries = $entryCache[$policies]
        if ($null -eq $entries) {
            $entries = @(foreach ($line in ($policies -split "`n")) {
                    if (-not $line) { continue }
                    $part = $line -split "`t", 4
                    if ($part.Count -ne 4) { throw 'A condensed policy entry does not have four fields.' }
                    [pscustomobject]@{
                        id                      = $part[0]
                        result                  = $part[1]
                        enforcedGrantControls   = $(if ($part[2]) { [string[]]@($part[2] | ConvertFrom-Json) } else { [string[]]@() })
                        enforcedSessionControls = $(if ($part[3]) { [string[]]@($part[3] | ConvertFrom-Json) } else { [string[]]@() })
                    }
                })
            $entryCache[$policies] = $entries
        }
        $last = $item.LastSeen
        if ($null -ne $last) { $last = [datetime]::new($last.Ticks - ($last.Ticks % [timespan]::TicksPerSecond), [System.DateTimeKind]::Utc) }
        $compliant = switch ([string]$row.DeviceCompliant) { 'true' { $true } 'false' { $false } default { $null } }
        $errorCode = 0
        [void][int]::TryParse([string]$row.ErrorCode, [ref]$errorCode)
        $tokenCode = 0
        $tokenStatus = if ([int]::TryParse([string]$row.TokenCode, [ref]$tokenCode)) { [pscustomobject]@{ signInSessionStatusCode = $tokenCode } } else { $null }
        [pscustomobject]@{
            createdDateTime                  = $last
            userId                           = [string]$row.UserId
            userPrincipalName                = [string]$row.UserPrincipalName
            appDisplayName                   = [string]$row.AppDisplayName
            resourceDisplayName              = [string]$row.ResourceDisplayName
            clientAppUsed                    = [string]$row.ClientAppUsed
            deviceDetail                     = [pscustomobject]@{ operatingSystem = [string]$row.DeviceOS; isCompliant = $compliant; trustType = [string]$row.DeviceTrust }
            location                         = [pscustomobject]@{ countryOrRegion = [string]$row.Country }
            status                           = [pscustomobject]@{ errorCode = $errorCode; failureReason = [string]$row.FailureReason }
            signInEventTypes                 = [string[]]@('nonInteractiveUser')
            tokenProtectionStatusDetails     = $tokenStatus
            appliedConditionalAccessPolicies = $entries
            CAInvSignInCount                 = [int]$item.Count
            CAInvHadPolicies                 = [string]$row.Had -eq 'True'
        }
    }
    @($rows | Sort-Object -Property createdDateTime -Descending -Stable)
}

function Format-CAInvNonInteractiveSourceNote {
    <#
    .SYNOPSIS
    One sentence that says where the non-interactive sign-ins of this run came from, or '' when they were not read.
    .DESCRIPTION
    Uses Get-CAInvSignInReadStats -Kind NonInteractive, the same stats the Policy impact page shows.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $stats = try { Get-CAInvSignInReadStats -Kind NonInteractive } catch { $null }
    # A read that failed was not served by any source; the verdict already says the sign-ins were not read.
    if ($null -eq $stats -or (Get-CAInvProperty -InputObject $stats -Path 'Succeeded' -Default $true) -eq $false) { return '' }
    $source = [string](Get-CAInvProperty -InputObject $stats -Path 'Source' -Default 'Graph')
    if ($source -eq 'Log Analytics') {
        $workspace = [string](Get-CAInvProperty -InputObject $stats -Path 'Workspace' -Default '')
        $name = if ($workspace) { ' (workspace ' + ($workspace -split '/')[-1] + ')' } else { '' }
        return " The non-interactive sign-ins were read from Log Analytics$name."
    }
    $reason = [string](Get-CAInvProperty -InputObject $stats -Path 'FallbackReason' -Default '')
    if (-not $reason) { return ' The non-interactive sign-ins were read from Graph.' }
    if ([string](Get-CAInvProperty -InputObject $stats -Path 'FallbackKind' -Default '') -eq 'Failed') {
        return " The non-interactive sign-ins were read from Graph, because Log Analytics failed: $($reason.TrimEnd('.'))."
    }
    " The non-interactive sign-ins were read from Graph; Log Analytics was not used: $($reason.TrimEnd('.'))."
}
