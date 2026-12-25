function Read-CAInvImpactNonInteractiveSignIn {
    <#
    .SYNOPSIS
    Returns the non-interactive sign-ins of the last -Days days for the Policy impact page: from Log Analytics when
    the workspace provably holds the whole window, otherwise from Graph exactly as Read-CAInvNonInteractiveSignIn.
    .DESCRIPTION
    Non-interactive sign-ins (token refreshes) are often a hundred times the interactive ones, and Graph serves them
    at 5 requests per 10 seconds: 14 days of a 32-user tenant took over 8 minutes. Log Analytics can group identical
    sign-ins in the query, so the page receives a few thousand rows instead of a hundred thousand.

    Log Analytics is the base of the window when the workspace can prove it holds the window's sign-ins (see
    Read-CAInvImpactLogAnalytics). The periods it misses, and the last two hours, are read from Graph, with half an
    hour around each missing period; each moment of the window comes from exactly one source, so nothing counts
    twice. Any doubt that does not come from a missing period (not eligible, a query error, a truncated or
    incomplete answer) reads the whole window from Graph and records why in the read stats
    (Get-CAInvSignInReadStats -Kind NonInteractive: Source, FallbackKind, FallbackReason). A failed Graph read of a
    missing period is not retried with the whole window from Graph: the error is kept for the run and thrown again.

    -GraphOnly (CAInventory.ImpactGraphOnly) reads the whole window from Graph without looking at Log Analytics: the
    workspace is not resolved, the cached decision is not read, and the stats say Source Graph with FallbackKind
    Setting. Use it when every sign-in must count, for example just before a policy goes On; in a busy tenant it can
    take more than an hour.

    The Log Analytics rows are condensed: one row per group of sign-ins that are identical in every field the
    impact model reads, with CAInvSignInCount and the newest createdDateTime (see Get-CAInvPolicyImpact). They are
    cached like the Graph read, per run, tenant and window, and are shared and read-only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int] $Days,
        # The end of the window; a parameter so a test can pin it.
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow,
        # CAInventory.ImpactGraphOnly: the whole window from Graph, Log Analytics is not used.
        [switch] $GraphOnly
    )
    Write-CAInvTrace 'helper Read-CAInvImpactNonInteractiveSignIn'
    if ($Days -lt 1 -or $Days -gt 30) {
        throw 'CAInventory.ImpactLookbackDays must be between 1 and 30.'
    }
    # The workspace is part of the cache key, so choosing another workspace in the same session reads again.
    $workspaceKey = if ($GraphOnly) { '' } else { try { [string](Get-CAInvTarget -ResolveWorkspace).WorkspaceId } catch { '' } }
    $cache = Get-CAInvRunStore -Name SignIn
    if (-not $script:CAInvSignInReadStats) { $script:CAInvSignInReadStats = @{} }
    $cached = if ($GraphOnly) { $null } else { $cache['NonInteractiveSource'] }
    $decision = $null
    if ($GraphOnly) {
        Write-CAInvTrace 'law decision skipped by setting'
        $decision = @{
            Days = $Days; WorkspaceKey = $workspaceKey; Source = 'Graph'; FallbackKind = 'Setting'
            FallbackReason = 'CAInventory.ImpactGraphOnly is true'; Workspace = $null; LogAnalyticsSeconds = 0
        }
    }
    elseif ($cached -and $cached.Days -eq $Days -and $cached.WorkspaceKey -eq $workspaceKey) {
        # A failed Graph read of a missing period: the same error again, without reading again.
        if ($cached.ContainsKey('Record')) { throw $cached.Record }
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
        $graphAnswer = $null
        try {
            $read = Read-CAInvImpactLogAnalytics -Days $Days -Now $Now
            if ($read.GraphRecord) { $graphAnswer = $read; $read = $null }
            elseif (-not $read.Succeeded) { $fallback = $read }
        }
        catch {
            # A bug or an unexpected answer is a reason to use Graph, never a reason to lose the page.
            $fallback = [pscustomobject]@{ FallbackKind = 'Failed'; FallbackReason = $_.Exception.Message; Workspace = $null }
        }
        # Outside the try above, so the error of a missing period is not turned into a whole-window read from Graph.
        if ($graphAnswer) {
            $record = $graphAnswer.GraphRecord
            Write-CAInvTrace "law decision graph failed workspace=$($graphAnswer.Workspace) error=$($record.Exception.Message)"
            $script:CAInvSignInReadStats['NonInteractive'] = [pscustomobject]@{
                Kind = 'NonInteractive'; Source = 'Log Analytics'; Workspace = $graphAnswer.Workspace; Days = $Days
                ReadAt = [datetime]::UtcNow; Succeeded = $false; Error = $record.Exception.Message
            }
            Set-CAInvRunStoreEntry -Name SignIn -Key NonInteractiveSource -Value @{
                Days = $Days; WorkspaceKey = $workspaceKey; Source = 'Log Analytics'; Record = $record
            }
            throw $record
        }
        if ($fallback) { Write-CAInvTrace "law decision fallback=$($fallback.FallbackKind) reason=$($fallback.FallbackReason) seconds=$([Math]::Round($watch.Elapsed.TotalSeconds, 1))" }
        else { Write-CAInvTrace "law decision used rows=$($read.Stats.Rows) slices=$($read.Stats.Slices) queries=$($read.Stats.Queries) splits=$($read.Stats.Splits) gaps=$(@($read.Stats.GraphGaps).Count) graphrows=$($read.Stats.GraphRows) seconds=$([Math]::Round($watch.Elapsed.TotalSeconds, 1))" }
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
    FallbackReason. A failed Graph read of a missing period returns GraphRecord (the error) instead, with no
    fallback: the caller shows the error, it does not read the whole window from Graph. Never returns part of
    the window.

    The workspace is the base. Its coverage is counted per five-minute bin (Get-CAInvImpactGap finds the periods
    it misses), and those periods, each with a margin (half an hour before, three hours after), and the last two hours are read from Graph
    (Read-CAInvNonInteractiveSignInRange). The workspace is queried for every other moment, in slices of hours so
    that each slice holds fewer than -RowBudget sign-ins (counted by the coverage query). The gaps are left out of
    each query (-Exclude), so no sign-in is counted from both sources. A slice returns at most as many groups as
    it has sign-ins, so the 500,000 record limit of the query API cannot be reached unless one hour alone holds
    more; that is still detected. A slice that hits the size or time limit is split in two and read again, down
    to one hour. Every slice must return a total that equals the sum of its groups, computed from the same
    materialized data, so a dropped row anywhere in the query fails the read instead of shrinking a count.
    Graph and the workspace are read at the same time, and up to -QueryLimit slices at once (Read-CAInvImpactSlice).

    With the optional permission ThreatHunting.Read.All, large missing periods come from Microsoft Defender, which holds
    the same sign-ins and condenses them in the query (Start-CAInvHuntingRead). Ten-minute checks, spread over the period, still
    come from Graph and are counted in Defender too. When Defender holds fewer in one of them, when fewer than two hold a sign-in, or
    when an answer is not complete, the whole period is read from Graph. The last two hours always come from Graph.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $Days,
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow,
        [ValidateRange(1, 500000)] [int] $RowBudget = 450000,
        # Far below the 200 queries per 30 seconds of the query API; reaching it means the data is not what we think.
        [ValidateRange(1, 1000)] [int] $MaxQueries = 300,
        # Slice queries at the same time. A user can run five (Learn, Azure Monitor service limits, log queries); one is
        # left for anything else this account runs.
        [ValidateRange(1, 5)] [int] $QueryLimit = 4,
        # Defender is asked when the missing periods hold at least this many sign-ins; Graph reads fewer in seconds.
        [ValidateRange(1, 1000000)] [int] $HuntingMinimum = 5000,
        # The interactive sign-ins from Graph (complete by construction), used to prove the export ran every hour.
        # Read from the run's cache (Read-CAInvSignIn) when not given.
        [AllowNull()] [AllowEmptyCollection()] [object[]] $InteractiveRows
    )
    Write-CAInvTrace 'helper Read-CAInvImpactLogAnalytics'
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $end = [datetimeoffset]::FromUnixTimeSeconds($Now.ToUnixTimeSeconds())
    # On a whole hour of the clock: the five-minute bins and the hours with interactive sign-ins are then the same on
    # every run. Counted from the moment of the run, the same sign-ins gave a gap one time and none the next (measured).
    $start = [datetimeoffset]::FromUnixTimeSeconds([long][Math]::Floor($end.AddDays(-$Days).ToUnixTimeSeconds() / 3600) * 3600)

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

    # 3b. Coverage from the data itself: counts per five-minute bin from two days before the window, so the oldest
    # record shows whether the table reaches back to the window start, and the skew between TimeGenerated (which the
    # slice queries prefilter on, for speed) and CreatedDateTime (which they select on, as Graph does) is measured.
    # Five minutes is the unit in which the gaps are found (Get-CAInvImpactGap).
    $from = $start.ToString($format, $culture)
    $coverageQuery = @"
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= datetime($from) - 2d
| where CreatedDateTime >= datetime($from) - 2d
| summarize Rows = count(), Earliest = min(CreatedDateTime), Latest = max(CreatedDateTime), MaxSkewSeconds = max(abs(datetime_diff('second', TimeGenerated, CreatedDateTime))) by Bin = bin_at(CreatedDateTime, 5m, datetime($from))
"@
    $coverage = try { Invoke-CAInvImpactQuery -Query $coverageQuery -Budget $budget } catch {
        $kind = if ($_.FullyQualifiedErrorId -like 'CAInvNotConnectedLogAnalytics*') { 'NotEligible' } else { 'Failed' }
        return New-CAInvImpactFallback $kind "the coverage query failed ($($_.Exception.Message))" $workspaceName
    }
    $bins = @{}
    $earliestAll = $null; $earliest = $null; $latest = $null; $skew = 0
    foreach ($row in $coverage) {
        $bin = ConvertTo-CAInvUtcDate $row.Bin
        $first = ConvertTo-CAInvUtcDate $row.Earliest
        $last = ConvertTo-CAInvUtcDate $row.Latest
        $count = 0L
        if ($null -eq $bin -or $null -eq $first -or $null -eq $last -or -not [long]::TryParse([string]$row.Rows, [ref]$count)) {
            return New-CAInvImpactFallback Failed 'the coverage query returned a row without bin, count or dates' $workspaceName
        }
        if ($null -ne $row.MaxSkewSeconds -and [double]$row.MaxSkewSeconds -gt $skew) { $skew = [double]$row.MaxSkewSeconds }
        if ($null -eq $earliestAll -or $first -lt $earliestAll) { $earliestAll = $first }
        $index = [int][Math]::Floor(($bin - $start.UtcDateTime).TotalMinutes / 5)
        $bins[$index] = $count + [long]$bins[$index]
        if ($index -lt 0) { continue }
        if ($null -eq $earliest -or $first -lt $earliest) { $earliest = $first }
        if ($null -eq $latest -or $last -gt $latest) { $latest = $last }
    }
    if ($null -eq $latest) {
        return New-CAInvImpactFallback NotEligible "workspace $workspaceName holds no non-interactive sign-ins in the window" $workspaceName
    }
    # Graph keeps 30 days with Entra ID P1 and 7 without. Unknown counts as 7: an empty answer must mean no sign-ins.
    $graphDays = try { if ((Get-CAInvLicense).EntraIdP1) { 30 } else { 7 } } catch { 7 }
    # An export that started in the window leaves a gap from the window start (Get-CAInvExportStart). Only a source that keeps
    # the whole window can fill it; the one-day tolerance is the one the page uses for AvailableFrom.
    if ($graphDays -lt $Days -and ($earliestAll - $start.UtcDateTime).TotalDays -gt 1) {
        return New-CAInvImpactFallback NotEligible "workspace $workspaceName holds non-interactive sign-ins only from $($earliestAll.ToString('yyyy-MM-dd HH:mm', $culture)) UTC, after the window start" $workspaceName
    }
    if ($skew -gt 86400) {
        return New-CAInvImpactFallback NotEligible "TimeGenerated and CreatedDateTime differ by more than a day in workspace $workspaceName" $workspaceName
    }
    # The newest record is the real end of the window; a day without any means the export is behind or stopped.
    if (($end.UtcDateTime - $latest).TotalHours -gt 24) {
        return New-CAInvImpactFallback NotEligible "the newest non-interactive sign-in in workspace $workspaceName is from $($latest.ToString('yyyy-MM-dd HH:mm', $culture)) UTC" $workspaceName
    }
    # The Graph interactive sign-ins show the hours in which the export should have rows: a successful interactive
    # sign-in is followed by token requests for the apps it opens. A failed one (a wrong password, a blocked or
    # interrupted sign-in) gets no tokens, so it proves nothing and is not counted. The last two hours are not
    # used: Log Analytics ingestion runs minutes to hours behind (Learn, data ingestion time).
    if (-not $PSBoundParameters.ContainsKey('InteractiveRows')) {
        $InteractiveRows = try { @(Read-CAInvSignIn) } catch {
            return New-CAInvImpactFallback NotEligible "the interactive sign-ins, needed to find the periods the export misses, could not be read ($($_.Exception.Message))" $workspaceName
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

    # 4a. The gaps: periods the workspace should hold sign-ins for and does not (Get-CAInvImpactGap). Each gap has
    # a margin on both sides, which Graph reads too. The two days before the window are judged as well, because the
    # recovery after a gap that ended just before the window runs into it. The last two hours are never judged; they are
    # read from Graph (tail), because ingestion is behind.
    $tailBin = $Days * 288 - 24
    # Bins before the first record say nothing when the export started there; its first day is a gap of its own.
    $completeFrom = Get-CAInvExportStart -FirstRecord $earliestAll -WindowStart $start.UtcDateTime -Days $Days -Retention $table.Retention
    $startBins = 0
    if ($null -ne $completeFrom) { $startBins = [Math]::Min($tailBin, [Math]::Max(0, [int][Math]::Ceiling(($completeFrom - $start.UtcDateTime).TotalMinutes / 5))) }
    $gaps = @(Get-CAInvImpactGap -Bins $bins -BinCount $tailBin -ActiveHours $graphHours -FirstBin -576 -StartBins $startBins -RestartMargin 288 -Start $start -Now $end -GraphDays $graphDays)
    if ($gaps.Count -gt 100) {
        return New-CAInvImpactFallback NotEligible "workspace $workspaceName misses non-interactive sign-ins in $($gaps.Count) separate periods" $workspaceName
    }
    # Per five-minute bin: read from Graph (inside a gap or in the tail) or from the workspace.
    $gapBin = [bool[]]::new($Days * 288)
    foreach ($gap in $gaps) { for ($b = $gap.From; $b -lt $gap.To; $b++) { $gapBin[$b] = $true } }
    $workspaceBins = 0L
    for ($b = 0; $b -lt $tailBin; $b++) { if (-not $gapBin[$b]) { $workspaceBins += [long]$bins[$b] } }
    if ($workspaceBins -eq 0) {
        return New-CAInvImpactFallback NotEligible "workspace $workspaceName holds no complete period of non-interactive sign-ins in the window" $workspaceName
    }

    # 4b. Slices: consecutive hours with fewer than RowBudget sign-ins together, counted outside the gaps and before
    # the tail. The last slice ends where the tail starts, so no hour is read twice.
    $lastHour = $Days * 24 - 3
    $hourSums = @{}
    for ($h = 0; $h -le $lastHour; $h++) {
        $hourSum = 0L
        for ($b = $h * 12; $b -lt ($h + 1) * 12; $b++) { if (-not $gapBin[$b]) { $hourSum += [long]$bins[$b] } }
        $hourSums[$h] = $hourSum
    }
    $slices = [System.Collections.Generic.List[object]]::new()
    $sliceFirst = 0; $sliceSum = 0L
    for ($h = 0; $h -le $lastHour; $h++) {
        $n = [long]$hourSums[$h]
        if ($h -gt $sliceFirst -and $sliceSum + $n -ge $RowBudget) { $slices.Add(@($sliceFirst, ($h - 1))); $sliceFirst = $h; $sliceSum = 0L }
        $sliceSum += $n
    }
    $slices.Add(@($sliceFirst, $lastHour))

    # 4c. Graph reads the gaps (each one split into pieces) and the tail, as ranges that do not overlap. Log Analytics
    # holds every moment outside them, so each moment comes from exactly one source.
    $tailFrom = $start.AddMinutes($tailBin * 5)
    $tailHeld = 0L
    for ($b = $tailBin; $b -lt $Days * 288; $b++) { $tailHeld += [long]$bins[$b] }
    # The tail is 24 bins (two hours). Expected from the workspace's own sign-ins there, or from the rate just before
    # the tail, whichever is larger; it only sizes the Graph pieces.
    $recent = [System.Collections.Generic.List[long]]::new()
    for ($b = [Math]::Max(0, $tailBin - 12); $b -lt $tailBin; $b++) { if ([long]$bins[$b] -gt 0) { $recent.Add([long]$bins[$b]) } }
    $tailRate = if ($recent.Count) { 24 * (($recent | Measure-Object -Sum).Sum / $recent.Count) } else { 0 }
    $tailExpected = [double][Math]::Max([double]$tailHeld, $tailRate)
    $rate = $workspaceBins / [Math]::Max(1, @($gapBin | Select-Object -First $tailBin | Where-Object { -not $_ }).Count)
    # The time before an export started expects nothing by itself; the usual rate sizes its Graph pieces.
    if ($startBins -gt 0) { $gaps[0].Expected = [Math]::Max([double]$gaps[0].Expected, $rate * ($gaps[0].To - $gaps[0].From)) }
    $hunting = Get-CAInvHuntingPeriod -Gap $gaps -Start $start -Rate $rate -Minimum $HuntingMinimum
    $ranges = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $gaps.Count; $i++) {
        # Of a period that Defender reads, Graph reads only the checks.
        $period = $hunting.Periods | Where-Object { $_.Gap -eq $i }
        $pieces = if ($period) { $period.Checks } else { Split-CAInvImpactRange -From $gaps[$i].From -To $gaps[$i].To -Expected $gaps[$i].Expected }
        foreach ($piece in @($pieces)) {
            $ranges.Add([pscustomobject]@{ From = $start.AddMinutes($piece.From * 5); To = $start.AddMinutes($piece.To * 5); Gap = $i })
        }
    }
    foreach ($piece in @(Split-CAInvImpactRange -From $tailBin -To ($Days * 288) -Expected $tailExpected)) {
        # The newest piece runs up to now, as the newest Graph slice does.
        $pieceTo = if ($piece.To -eq $Days * 288) { $null } else { $start.AddMinutes($piece.To * 5) }
        $ranges.Add([pscustomobject]@{ From = $start.AddMinutes($piece.From * 5); To = $pieceTo; Gap = -1 })
    }

    # 5. Both sources are read at the same time: the ranges are known before the first slice is read, and the two have
    # their own request limits. A session that cannot read in parallel reads Log Analytics first and then Graph.
    $graphStarted = $null
    $graphRead = $null
    $graphRecord = $null
    $huntingStarted = $null
    $huntingGroups = [System.Collections.Generic.List[object]]::new()
    $huntingSigns = @{}
    $huntingEarliest = @()
    $extraRead = $null
    try {
        try { $graphStarted = Start-CAInvNonInteractiveSignInRange -Days $Days -Range $ranges.ToArray() }
        catch { $graphRecord = $_ }
        $notApplied = (@(Get-CAInvImpactNotAppliedResult) | ForEach-Object { '"' + $_ + '"' }) -join ', '
        $limit = if ($null -ne $graphStarted -and $graphStarted.Job) { $QueryLimit } else { 1 }
        if ($hunting.Periods.Count -gt 0 -and $null -eq $graphRecord) {
            $graphVersion = if ($graphStarted.Job) { [string]$graphStarted.Items[0].GraphVersion } else { '' }
            $huntingStarted = Start-CAInvHuntingRead -Period $hunting.Periods -NotApplied $notApplied -GraphVersion $graphVersion
        }
        $law = Read-CAInvImpactSlice -Slice $slices.ToArray() -HourSum $hourSums -Gap $gaps -Start $start -NotApplied $notApplied -Budget $budget -Limit $limit
        if ($law.Failure) { return New-CAInvImpactFallback Failed $law.Failure $workspaceName }
        if ($null -eq $graphRecord) {
            try { $graphRead = Read-CAInvNonInteractiveSignInRange -Days $Days -Range $ranges.ToArray() -Started $graphStarted; $graphStarted = $null }
            catch { $graphRecord = $_ }
        }
        if ($null -eq $graphRecord -and $null -ne $huntingStarted) {
            $checked = @{}
            foreach ($item in @($graphRead.Stats.Ranges)) { $checked[([datetimeoffset]$item.From).UtcTicks] = [long]$item.SignIns }
            $again = [System.Collections.Generic.List[object]]::new()
            foreach ($answer in @(Complete-CAInvHuntingRead -Pending $huntingStarted)) {
                $period = $hunting.Periods | Where-Object { $_.Gap -eq $answer.Gap }
                $failure = $answer.Failure
                $filled = 0
                for ($n = 0; $n -lt $period.Checks.Count -and -not $failure; $n++) {
                    $inGraph = [long]$checked[$start.AddMinutes($period.Checks[$n].From * 5).UtcTicks]
                    if ($inGraph -gt 0) { $filled++ }
                    if ([long]$period.Counted[$n] -lt $inGraph) { $failure = "Defender holds $([long]$period.Counted[$n]) of $inGraph sign-ins in a check of ten minutes" }
                }
                if (-not $failure -and $filled -lt 2) { $failure = 'too few sign-ins to check Defender against Graph' }
                if (-not $failure) { $huntingGroups.AddRange($answer.Groups); $huntingSigns[$answer.Gap] = $answer.SignIns; $huntingEarliest += $answer.Earliest; continue }
                Write-CAInvTrace "hunting period from graph gap=$($answer.Gap) reason=$failure"
                $hunting.Reason = $failure
                $gap = $gaps[$answer.Gap]
                # Everything between the checks, which Graph already read.
                $open = $gap.From
                foreach ($check in $period.Checks) {
                    foreach ($piece in @(Split-CAInvImpactRange -From $open -To $check.From -Expected ($period.Expected * ($check.From - $open) / ($gap.To - $gap.From)))) {
                        $again.Add([pscustomobject]@{ From = $start.AddMinutes($piece.From * 5); To = $start.AddMinutes($piece.To * 5); Gap = $answer.Gap })
                    }
                    $open = $check.To
                }
            }
            $huntingStarted = $null
            if ($again.Count -gt 0) {
                try { $extraRead = Read-CAInvNonInteractiveSignInRange -Days $Days -Range $again.ToArray(); $ranges.AddRange($again) }
                catch { $graphRecord = $_ }
            }
        }
    }
    # Also when the workspace failed or the run is stopped: the whole window is then read from Graph, or nothing is.
    finally { Stop-CAInvSignInSlice -Pending $graphStarted; Stop-CAInvHuntingRead -Pending $huntingStarted }
    if ($null -ne $graphRecord) {
        # Not a reason to read the whole window from Graph: the caller gets the error and shows it.
        return [pscustomobject]@{ Succeeded = $false; GraphRecord = $graphRecord; FallbackKind = $null; FallbackReason = $null; Workspace = $workspaceName }
    }
    $graphReads = @(@($graphRead, $extraRead) | Where-Object { $null -ne $_ })
    $graphRows = @(foreach ($read in $graphReads) { $read.Rows })
    if ($huntingGroups.Count -gt 0) {
        # Defender gives only the error code; the text most sign-ins with that code have comes from the other sources.
        $texts = @{}
        $count = { $key = [string]$_.Code; if ($_.Text) { if (-not $texts.ContainsKey($key)) { $texts[$key] = @{} }; $texts[$key][[string]$_.Text] = [long]$_.Count + [long]$texts[$key][[string]$_.Text] } }
        foreach ($group in $law.Groups.Values) { [pscustomobject]@{ Code = $group.Row.ErrorCode; Text = $group.Row.FailureReason; Count = $group.Count } | ForEach-Object -Process $count }
        foreach ($signIn in @($graphRows) + @($InteractiveRows)) {
            if ($null -ne $signIn -and $signIn.status.failureReason) { [pscustomobject]@{ Code = $signIn.status.errorCode; Text = $signIn.status.failureReason; Count = [Math]::Max(1, [long]$signIn.CAInvSignInCount) } | ForEach-Object -Process $count }
        }
        $reasons = @{}
        foreach ($key in $texts.Keys) { $reasons[$key] = ($texts[$key].GetEnumerator() | Sort-Object -Property @{ Expression = 'Value'; Descending = $true }, Key | Select-Object -First 1).Key }
        foreach ($group in $huntingGroups) { $group.Row.FailureReason = [string]$reasons[$group.Row.ErrorCode] }
    }
    $converted = ConvertFrom-CAInvImpactSignInGroup -Group @(@($law.Groups.Values) + $huntingGroups.ToArray())
    $graphCount = [long]($graphReads | ForEach-Object { $_.Stats.Rows } | Measure-Object -Sum).Sum
    $huntingCount = [long]($huntingSigns.Values | Measure-Object -Sum).Sum
    $rangeSigns = @{}
    foreach ($item in @($graphReads | ForEach-Object { $_.Stats.Ranges })) { $rangeSigns[([datetimeoffset]$item.From).UtcTicks] = [long]$item.SignIns }
    $gapSigns = @{}
    foreach ($range in $ranges) {
        $signIns = [long]$rangeSigns[([datetimeoffset]$range.From).UtcTicks]
        if ($range.Gap -ge 0) { $gapSigns[$range.Gap] = $signIns + [long]$gapSigns[$range.Gap] }
    }
    $graphLatest = $null
    foreach ($signIn in $graphRows) {
        $when = ConvertTo-CAInvUtcDate $signIn.createdDateTime
        if ($null -ne $when -and ($null -eq $graphLatest -or $when -gt $graphLatest)) { $graphLatest = $when }
    }
    $graphEarliest = @(foreach ($read in $graphReads) { if ($null -ne $read.Stats.Earliest) { ([datetimeoffset]$read.Stats.Earliest).UtcDateTime } })
    $allEarliest = @(@($earliest) + $graphEarliest + $huntingEarliest) | Where-Object { $null -ne $_ } | Sort-Object | Select-Object -First 1
    $huntingLatest = @($huntingGroups | ForEach-Object { $_.LastSeen } | Sort-Object -Descending | Select-Object -First 1)
    $allLatest = @(@($latest, $graphLatest) + $huntingLatest) | Where-Object { $null -ne $_ } | Sort-Object -Descending | Select-Object -First 1

    # Only for information: the workspace reports when its daily cap stopped ingestion (Learn, "Set daily cap on Log
    # Analytics workspace"). An error here is ignored; the result does not depend on it.
    $dailyCap = @()
    if ($gaps.Count -gt 0) {
        $capQuery = '_LogOperation | where TimeGenerated >= datetime(' + $from + ') - 1d | where Category =~ "Ingestion" | where Detail contains "OverQuota" | summarize by TimeGenerated | order by TimeGenerated asc'
        try {
            # Assigned first: the helper returns the list as one object, which a pipeline would not take apart.
            $capRows = Invoke-CAInvImpactQuery -Query $capQuery -Budget $budget
            $dailyCap = @(foreach ($row in $capRows) { ConvertTo-CAInvUtcDate $row.TimeGenerated })
        }
        catch { $dailyCap = @() }
    }

    $gapList = [object[]]@(for ($i = 0; $i -lt $gaps.Count; $i++) {
            [pscustomobject]@{ From = $start.AddMinutes($gaps[$i].From * 5).UtcDateTime; To = $start.AddMinutes($gaps[$i].To * 5).UtcDateTime; SignIns = [long]$gapSigns[$i] + [long]$huntingSigns[$i]; Source = $(if ($huntingSigns.ContainsKey($i)) { 'Defender' } else { 'Graph' }) }
        })
    $allRows = [object[]]@(@($converted) + $graphRows)
    $stats = [pscustomobject]@{
        Kind            = 'NonInteractive'
        EventType       = 'nonInteractiveUser'
        Source          = 'Log Analytics'
        Workspace       = $workspaceName
        Days            = $Days
        From            = $start
        To              = $end
        Earliest        = $allEarliest
        Latest          = $allLatest
        Rows            = $law.Total + $graphCount + $huntingCount
        GroupedRows     = $allRows.Count
        QueryRows       = $law.QueryRows
        Queries         = $budget.Count
        Slices          = $law.Read
        Splits          = $law.Splits
        Retention       = $table.Retention
        GraphRows       = $graphCount
        GraphPages      = [int]($graphReads | ForEach-Object { $_.Stats.Pages } | Measure-Object -Sum).Sum
        DefenderRows    = $huntingCount
        DefenderReason  = $hunting.Reason
        GraphGaps       = $gapList
        GraphTailFrom   = $tailFrom.UtcDateTime
        DailyCapReached = [object[]]@($dailyCap)
        ReadAt          = [datetime]::UtcNow
        Succeeded       = $true
        Error           = $null
        FallbackKind    = $null
        FallbackReason  = $null
    }
    [pscustomobject]@{ Succeeded = $true; Rows = $allRows; Stats = $stats }
}

function Get-CAInvHuntingPeriod {
    <#
    .SYNOPSIS
    The missing periods that Defender reads instead of Graph, and the reason when it was asked and cannot be used.
    .DESCRIPTION
    -Rate is the number of sign-ins per five-minute bin where the workspace is complete: the Expected of a gap at the start of
    an export says little. At most ten periods, the largest first, and none that Graph reads in a few requests. Each period
    gets checks of ten minutes that Graph reads and Defender only counts: one per eight hours, at least three, and at most
    about forty in total, because each costs Graph a request. They lie at equal distances and the last one ends the period.
    Returns Periods (Gap, From, To, Expected; Checks as bin ranges, First and Step in seconds for the query, Counted per check)
    and Reason. One failed count means that Defender is not used.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Gap,
        [Parameter(Mandatory)] [datetimeoffset] $Start,
        [Parameter(Mandatory)] [double] $Rate,
        [Parameter(Mandatory)] [int] $Minimum
    )
    $out = [pscustomobject]@{ Periods = @(); Reason = $null }
    $found = @(for ($i = 0; $i -lt @($Gap).Count; $i++) {
            $bins = $Gap[$i].To - $Gap[$i].From
            $expected = [Math]::Max([double]$Gap[$i].Expected, $bins * $Rate)
            if ($bins -ge 24 -and $expected -ge $Minimum / 5) {
                [pscustomobject]@{ Gap = $i; From = $Start.AddMinutes($Gap[$i].From * 5); To = $Start.AddMinutes($Gap[$i].To * 5); Expected = $expected; Checks = @(); First = $null; Step = 0; Counted = @{} }
            }
        })
    $found = @($found | Sort-Object -Property Expected -Descending | Select-Object -First 10)
    $sum = [double]($found | Measure-Object -Property Expected -Sum).Sum
    if ($sum -lt $Minimum) { Write-CAInvTrace "hunting not used: periods=$(@($Gap).Count) expected=$([long]$sum) minimum=$Minimum"; return $out }
    if (-not (Test-CAInvHuntingScope)) { Write-CAInvTrace 'hunting not used: no ThreatHunting.Read.All'; return $out }
    try {
        Assert-CAInvSignInTenant
        $most = [Math]::Max(3, [int][Math]::Floor(40 / $found.Count))
        foreach ($period in $found) {
            $item = $Gap[$period.Gap]
            $bins = $item.To - $item.From
            $number = [Math]::Min($most, [Math]::Max(3, [int][Math]::Ceiling($bins / 96)))
            $distance = [int][Math]::Floor(($bins - 2) / ($number - 1))
            $firstBin = $item.To - 2 - ($number - 1) * $distance
            $period.Checks = @(for ($n = 0; $n -lt $number; $n++) { [pscustomobject]@{ From = $firstBin + $n * $distance; To = $firstBin + $n * $distance + 2 } })
            $period.First = $Start.AddMinutes($firstBin * 5)
            $period.Step = $distance * 300
            $period.Counted = Measure-CAInvHuntingSignIn -First $period.First -To $period.To -Step $period.Step
        }
        $out.Periods = $found
    }
    catch {
        $out.Reason = $_.Exception.Message
        Write-CAInvTrace "hunting not used: $($out.Reason)"
    }
    $out
}

function Read-CAInvImpactSlice {
    <#
    .SYNOPSIS
    Reads the slices of the impact window from Log Analytics, up to -Limit at a time, and merges their groups.
    .DESCRIPTION
    Each -Slice is a pair of hour indexes (first and last, counted from -Start); together they cover the window without
    holes. The answers are merged in the order of the hours, whatever order they arrive in, so the result does not
    depend on -Limit. With -Limit 1 the queries run in this runspace. A slice that hits a limit of a single query is
    split in two, down to one hour.
    Returns Groups, Total (sign-ins), QueryRows, Read (slices), Splits and Failure: the reason when a slice cannot be
    read completely, and the rest is then of no use.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object[]] $Slice,
        [Parameter(Mandatory)] [hashtable] $HourSum,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Gap,
        [Parameter(Mandatory)] [datetimeoffset] $Start,
        [Parameter(Mandatory)] [string] $NotApplied,
        [Parameter(Mandatory)] [hashtable] $Budget,
        [ValidateRange(1, 5)] [int] $Limit = 1
    )
    Write-CAInvTrace "helper Read-CAInvImpactSlice slices=$($Slice.Count) limit=$Limit"
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $separator = [string][char]0x1F
    $groups = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $out = [pscustomobject]@{ Groups = $groups; Total = 0L; QueryRows = 0L; Read = 0; Splits = 0; Failure = $null }
    # By first hour, so the earliest slice always goes first, also after a split.
    $pending = [System.Collections.Generic.SortedList[int, object]]::new()
    foreach ($item in $Slice) { $pending.Add([int]$item[0], $item) }
    $running = [System.Collections.Generic.List[object]]::new()
    $ready = @{}
    $next = $pending.Keys[0]
    # The first hour of the earliest slice that failed for good; nothing after it is worth a query.
    $failedAt = [int]::MaxValue
    try {
        while ($pending.Count -gt 0 -or $running.Count -gt 0 -or $ready.Count -gt 0) {
            # Answers that wait for an earlier slice are held in memory, so their number is limited as well.
            while ($pending.Count -gt 0 -and $pending.Keys[0] -lt $failedAt -and $running.Count -lt $Limit -and ($ready.Count -lt $Limit -or $pending.Keys[0] -eq $next)) {
                $hours = $pending.Values[0]
                $pending.RemoveAt(0)
                # A slice without any sign-in outside the gaps has nothing to read.
                $expected = 0L
                for ($h = $hours[0]; $h -le $hours[1]; $h++) { $expected += [long]$HourSum[$h] }
                if ($expected -eq 0) { $ready[$hours[0]] = @{ Hours = $hours; Rows = $null }; continue }
                # The gaps that overlap this slice are read from Graph, so the workspace query leaves them out.
                $excluded = @($Gap | Where-Object { $_.From -lt ($hours[1] + 1) * 12 -and $_.To -gt $hours[0] * 12 } | ForEach-Object {
                        [pscustomobject]@{ From = $Start.AddMinutes($_.From * 5); To = $Start.AddMinutes($_.To * 5) }
                    })
                $query = New-CAInvImpactSignInQuery -From $Start.AddHours($hours[0]) -To $Start.AddHours($hours[1] + 1) -NotApplied $NotApplied -Exclude $excluded
                $entry = @{ Hours = $hours; Query = $query; Started = $null; Record = $null }
                if ($Limit -gt 1) {
                    try {
                        Wait-CAInvImpactQueryBudget -Budget $Budget
                        $entry.Started = Start-CAInvLogAnalyticsQuery -Query $query -Background
                    }
                    catch { $entry.Record = $_ }
                }
                $running.Add($entry)
            }
            if ($running.Count -gt 0) {
                # One that needs no waiting first; otherwise whichever finishes first.
                $entry = $running | Where-Object { -not $_.Started -or -not $_.Started.Job } | Select-Object -First 1
                if (-not $entry) {
                    $done = Wait-Job -Job @($running | ForEach-Object { $_.Started.Job }) -Any
                    $entry = $running | Where-Object { $_.Started.Job.Id -eq $done.Id } | Select-Object -First 1
                }
                $hours = $entry.Hours
                try {
                    if ($entry.Record) { throw $entry.Record }
                    $rows = Invoke-CAInvImpactQuery -Query $entry.Query -Budget $Budget -Started $entry.Started
                    $ready[$hours[0]] = @{ Hours = $hours; Rows = $rows }
                    $rows = $null
                }
                catch {
                    $message = $_.Exception.Message
                    # Only the limits of a single query are worth a smaller slice; any other error would fail again.
                    $tooLarge = $message -match 'E_QUERY_RESULT_SET_TOO_LARGE|PartialError|exceeded|too large|time ?out|timed out|E_RUNAWAY_QUERY|LowMemory|memory|\b504\b|Gateway ?Timeout'
                    if (-not $tooLarge -or $hours[1] -le $hours[0]) {
                        # Reported in the order of the hours, like the rows, so the reason does not depend on -Limit.
                        $ready[$hours[0]] = @{ Hours = $hours; Rows = $null; Failure = "the query for $($Start.AddHours($hours[0]).ToString($format, $culture)) failed ($message)" }
                        $failedAt = [Math]::Min($failedAt, $hours[0])
                    }
                    else {
                        Write-CAInvTrace "law split hours=$($hours[0])-$($hours[1]) reason=$($message.Substring(0, [Math]::Min(160, $message.Length)))"
                        $middle = $hours[0] + [int][Math]::Floor(($hours[1] - $hours[0]) / 2)
                        $pending.Add($hours[0], @($hours[0], $middle))
                        $pending.Add($middle + 1, @(($middle + 1), $hours[1]))
                        $out.Splits++
                    }
                }
                [void]$running.Remove($entry)
            }
            while ($ready.ContainsKey($next)) {
                $hours = $ready[$next].Hours
                $rows = $ready[$next].Rows
                if ($ready[$next].Failure) { $out.Failure = $ready[$next].Failure; return $out }
                $ready.Remove($next)
                $next = $hours[1] + 1
                if ($null -eq $rows) { continue }
                # The record limit truncates silently in some clients; an answer at the limit is never trusted.
                if ($rows.Count -ge 500000) {
                    $out.Failure = "the query for $($Start.AddHours($hours[0]).ToString($format, $culture)) returned $($rows.Count) rows, the query API limit"
                    return $out
                }
                $out.Read++
                $out.QueryRows += $rows.Count
                $totalRows = @($rows | Where-Object { $_.RowKind -eq 'total' })
                if ($totalRows.Count -ne 1) { $out.Failure = 'a slice query returned no total row'; return $out }
                $sliceTotal = [long]$totalRows[0].SignInCount
                $sliceCount = 0L
                foreach ($row in $rows) {
                    if ($row.RowKind -ne 'group') { continue }
                    $count = 0L
                    if (-not [long]::TryParse([string]$row.SignInCount, [ref]$count) -or $count -lt 1) { $out.Failure = 'a group row has no valid SignInCount'; return $out }
                    $sliceCount += $count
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
                if ($sliceCount -ne $sliceTotal) { $out.Failure = "a slice query grouped $sliceCount of $sliceTotal sign-ins"; return $out }
                $out.Total += $sliceTotal
            }
        }
        $out
    }
    finally {
        # Queries that nobody waits for any more: after a failure, or when the run is stopped.
        foreach ($entry in $running) { if ($entry.Started -and $entry.Started.Job) { Remove-Job -Job $entry.Started.Job -Force -ErrorAction Ignore } }
    }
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
    With -Started (Start-CAInvLogAnalyticsQuery -Background, after Wait-CAInvImpactQueryBudget) the first attempt is
    that query.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Query,
        [Parameter(Mandatory)] [hashtable] $Budget,
        [AllowNull()] [object] $Started
    )
    if ($null -eq $Started) { Wait-CAInvImpactQueryBudget -Budget $Budget }
    # A throttled or briefly unavailable service is asked again: giving up would read the whole window from
    # Graph, which takes most of an hour in a busy tenant. Size and time limits are not retried here; the caller
    # splits the slice for those.
    $retries = if ($Budget.ContainsKey('Retries')) { [int]$Budget.Retries } else { 3 }
    for ($attempt = 0; ; $attempt++) {
        $queryStart = [datetime]::UtcNow
        try { $rowsOut = @(if ($attempt -eq 0 -and $null -ne $Started) { Receive-CAInvLogAnalyticsQuery -Started $Started } else { Read-CAInvLogAnalytics -Query $Query }); Write-CAInvTrace "law query ok rows=$($rowsOut.Count) attempt=$attempt seconds=$([Math]::Round(([datetime]::UtcNow - $queryStart).TotalSeconds, 1))"; return , $rowsOut }
        catch {
            $message = [string]$_.Exception.Message
            $status = 0
            $response = $_.Exception.Response
            if ($null -ne $response) { try { $status = [int]$response.StatusCode } catch { $status = 0 } }
            # A 504 is the query running past its 3-minute server timeout (Learn, Log Analytics timeouts). Asking again
            # waits the same 3 minutes, so it is not transient: the caller splits the slice instead.
            $transient = $status -in @(429, 500, 502, 503) -or ($status -eq 0 -and $message -match '\b(429|502|503)\b|TooManyRequests|ServiceUnavailable|BadGateway')
            Write-CAInvTrace "law query error status=$status attempt=$attempt transient=$transient seconds=$([Math]::Round(([datetime]::UtcNow - $queryStart).TotalSeconds, 1))"
            if (-not $transient -or $attempt -ge $retries) { throw }
            $delay = 5 * [Math]::Pow(2, $attempt)
            if ($null -ne $response) {
                try { $after = $response.Headers.RetryAfter; if ($null -ne $after -and $null -ne $after.Delta) { $delay = [Math]::Ceiling($after.Delta.TotalSeconds) } } catch { }
            }
            Start-Sleep -Seconds ([int][Math]::Min([Math]::Max($delay, 1), 60))
        }
    }
}

function Wait-CAInvImpactQueryBudget {
    <#
    .SYNOPSIS
    Counts one Log Analytics query in -Budget, and waits first when the last 30 seconds are full. Throws past Max.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Budget)
    if ($Budget.Count -ge $Budget.Max) { throw "more than $($Budget.Max) Log Analytics queries would be needed" }
    $sent = $Budget.Sent
    $limit = if ($Budget.ContainsKey('PerWindow')) { $Budget.PerWindow } else { 150 }
    $seconds = if ($Budget.ContainsKey('WindowSeconds')) { $Budget.WindowSeconds } else { 30 }
    while ($sent.Count -ge $limit) {
        $age = [datetime]::UtcNow - $sent.Peek()
        if ($age.TotalSeconds -ge $seconds) { [void]$sent.Dequeue() }
        else {
            Write-CAInvTrace "law wait queries=$($sent.Count) window=$seconds"
            Start-Sleep -Seconds ([Math]::Max(1, [int][Math]::Ceiling($seconds - $age.TotalSeconds)))
        }
    }
    $sent.Enqueue([datetime]::UtcNow)
    $Budget.Count++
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
        [Parameter(Mandatory)] [string] $NotApplied,
        # Periods that Graph reads instead (Read-CAInvImpactLogAnalytics gaps): each object has From and To, [From, To).
        # Left out of the query so that no sign-in is counted from both sources.
        [AllowNull()] [object[]] $Exclude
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
    foreach ($period in @($Exclude)) {
        if ($null -eq $period) { continue }
        $periodFrom = ([datetimeoffset]$period.From).ToString($format, $culture)
        $periodTo = ([datetimeoffset]$period.To).ToString($format, $culture)
        $created += "`n| where not(CreatedDateTime >= datetime($periodFrom) and CreatedDateTime < datetime($periodTo))"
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

function Get-CAInvImpactGap {
    <#
    .SYNOPSIS
    The periods in which the workspace misses non-interactive sign-ins, as five-minute bin ranges.
    .DESCRIPTION
    -Bins counts the sign-ins per five-minute bin (bin index to count; a missing bin is 0). Bins -FirstBin to
    -BinCount - 1 are judged; the window starts at bin 0, a negative -FirstBin adds time before it, and only the part
    of a gap inside the window is returned. -ActiveHours counts the successful interactive sign-ins from Graph per hour (hour index
    to count): every such sign-in is followed by token requests, so an hour with one and no workspace rows is a gap.

    Returns objects From and To (bin indexes, To exclusive) and Expected (the sign-ins the gap should hold), by From.
    A run of empty bins is a gap when it is expected to hold 50 or more sign-ins, when it is 24 hours or longer, or
    when an hour lies completely in it and Graph had sign-ins then. A quiet stretch below that is ignored. In a small
    tenant sign-ins come in bursts, so a quiet stretch can look like a gap (measured: whole weekends). With -Start and
    -GraphDays Graph is asked whether it has a sign-in in the empty bins (Get-CAInvQuietRun); without one it is no gap.
    Each gap is widened, because its edges are incomplete too: by 30 minutes before it (sign-ins created just before the daily
    cap stops ingestion are still under way) and by three hours after it (measured: sign-ins kept missing for up to
    an hour and a half after the workspace received rows again; every sign-in after that was there).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [hashtable] $Bins,
        [Parameter(Mandatory)] [int] $BinCount,
        [AllowNull()] [hashtable] $ActiveHours,
        [ValidateRange(-100000, 0)] [int] $FirstBin = 0,
        # The time of bin 0, the end of the window and the days Graph keeps: needed to ask Graph. 0 days: Graph is not asked.
        [datetimeoffset] $Start,
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow,
        [ValidateRange(0, 30)] [int] $GraphDays = 0,
        # The first bins of the window that are incomplete because the export had just started (Get-CAInvExportStart).
        [ValidateRange(0, 100000)] [int] $StartBins = 0,
        # Bins after an outage of a day or longer, or one that began within a day of the first record, instead of three
        # hours: the export then starts again, and it delivers only a part at first (Get-CAInvExportStart).
        [ValidateRange(0, 100000)] [int] $RestartMargin = 0
    )
    Write-CAInvTrace 'helper Get-CAInvImpactGap'
    if (-not $Bins) { $Bins = @{} }
    if (-not $ActiveHours) { $ActiveHours = @{} }
    # Runs of empty bins. Two runs with at most two bins between them are one run: a single busy bin is not a
    # sign that the export works again.
    $zeroRuns = [System.Collections.Generic.List[object]]::new()
    # When the export started in the window, nothing before its first record is judged; its first day is, because an
    # outage that ends in or just after that day has its own margin.
    $bin = $FirstBin
    if ($StartBins -gt 0) { while ($bin -lt $BinCount -and [long]$Bins[$bin] -eq 0) { $bin++ } }
    $firstRecord = $bin
    while ($bin -lt $BinCount) {
        if ([long]$Bins[$bin] -ne 0) { $bin++; continue }
        $runStart = $bin
        while ($bin -lt $BinCount -and [long]$Bins[$bin] -eq 0) { $bin++ }
        $zeroRuns.Add([pscustomobject]@{ From = $runStart; To = $bin })
    }
    $rule = @{ Bins = $Bins; BinCount = $BinCount; ActiveHours = $ActiveHours; FirstBin = $FirstBin; RestartMargin = $RestartMargin }
    if ($StartBins -gt 0) { $rule.SettledFrom = $firstRecord + 288 }
    # What ends within the first day of the export is read anyway, so Graph is not asked about it.
    $found = @(Get-CAInvGapFromRun -Run $zeroRuns.ToArray() @rule | Where-Object { $_.To -gt $StartBins })
    if ($GraphDays -gt 0 -and $found.Count -gt 0) {
        # Graph judges each empty run on its own: in a small tenant one real gap would otherwise keep every quiet
        # hour it was joined with. The rule then runs again on what is left.
        $asked = @(foreach ($gap in $found) { foreach ($part in $gap.Parts) { [pscustomobject]@{ From = $part.From; To = $part.To; Expected = $gap.Average * ($part.To - $part.From) } } })
        $quiet = @(Get-CAInvQuietRun -Run $asked -Start $Start -Now $Now -GraphDays $GraphDays)
        if ($quiet.Count -gt 0) { $found = @(Get-CAInvGapFromRun -Run @($zeroRuns | Where-Object { $_.From -notin $quiet }) @rule | Where-Object { $_.To -gt $StartBins }) }
    }
    if ($StartBins -gt 0) { $found = @([pscustomobject]@{ From = 0; To = [Math]::Min($StartBins, $BinCount); Expected = 0.0 }) + $found }
    $found = @($found | Sort-Object -Property From)

    # Widened gaps that overlap or touch become one. The sign-ins the workspace holds in the final range are added
    # once per final range.
    $merged = [System.Collections.Generic.List[object]]::new()
    foreach ($gap in $found) {
        $last = if ($merged.Count -gt 0) { $merged[$merged.Count - 1] } else { $null }
        if ($null -ne $last -and $gap.From -le $last.To) {
            $last.To = [Math]::Max($last.To, $gap.To)
            $last.Expected += $gap.Expected
        }
        else { $merged.Add([pscustomobject]@{ From = $gap.From; To = $gap.To; Expected = [double]$gap.Expected }) }
    }
    foreach ($gap in $merged) {
        $held = 0L
        for ($n = $gap.From; $n -lt $gap.To; $n++) { $held += [long]$Bins[$n] }
        $gap.Expected = [double]($gap.Expected + $held)
    }
    @($merged | Sort-Object -Property From)
}

function Get-CAInvGapFromRun {
    <#
    .SYNOPSIS
    The gaps in a list of runs of empty bins: joined, held against the rule of Get-CAInvImpactGap, and widened.
    .DESCRIPTION
    Returns per gap From, To and Expected inside the window, Average (sign-ins per busy bin around it) and Parts (the
    empty runs it was joined from). The other parameters are those of Get-CAInvImpactGap.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Run,
        [Parameter(Mandatory)] [hashtable] $Bins,
        [Parameter(Mandatory)] [int] $BinCount,
        [Parameter(Mandatory)] [hashtable] $ActiveHours,
        [Parameter(Mandatory)] [int] $FirstBin,
        # RestartMargin is used after an outage of a day or longer, and after one that began before bin -SettledFrom.
        [int] $RestartMargin = 0,
        [int] $SettledFrom = [int]::MinValue
    )
    Write-CAInvTrace "helper Get-CAInvGapFromRun runs=$($Run.Count)"
    $joined = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Run) {
        $last = if ($joined.Count -gt 0) { $joined[$joined.Count - 1] } else { $null }
        if ($null -ne $last -and $item.From - $last.To -le 2) { $last.To = $item.To; $last.Parts.Add($item) }
        else {
            $parts = [System.Collections.Generic.List[object]]::new()
            $parts.Add($item)
            $joined.Add([pscustomobject]@{ From = $item.From; To = $item.To; Parts = $parts })
        }
    }
    foreach ($stretch in $joined) {
        $from = [int]$stretch.From
        $to = [int]$stretch.To
        # The sign-ins of the busy bins just before and just after the run (one hour each), inside the bins judged.
        $sum = 0L; $count = 0
        for ($n = [Math]::Max($FirstBin, $from - 12); $n -lt $from; $n++) { if ([long]$Bins[$n] -gt 0) { $sum += [long]$Bins[$n]; $count++ } }
        for ($n = $to; $n -lt [Math]::Min($BinCount, $to + 12); $n++) { if ([long]$Bins[$n] -gt 0) { $sum += [long]$Bins[$n]; $count++ } }
        $average = if ($count -gt 0) { $sum / $count } else { 0 }
        $expected = [double]($average * ($to - $from))
        $isGap = $expected -ge 50 -or ($to - $from) -ge 288
        if (-not $isGap) {
            for ($h = [int][Math]::Ceiling($from / 12); ($h + 1) * 12 -le $to; $h++) {
                if ([int]$ActiveHours[$h] -gt 0) { $isGap = $true; break }
            }
        }
        if (-not $isGap) { continue }
        # Only the part inside the window: a gap before it can still reach into it with its margin.
        $gapFrom = [Math]::Max(0, $from - 6)
        $after = if ($RestartMargin -gt 0 -and (($to - $from) -ge 288 -or $from -lt $SettledFrom)) { [Math]::Max(36, $RestartMargin) } else { 36 }
        $gapTo = [Math]::Min($BinCount, $to + $after)
        if ($gapTo -le $gapFrom) { continue }
        [pscustomobject]@{
            From = $gapFrom; To = $gapTo; Expected = [double]($average * [Math]::Max(0, $to - [Math]::Max(0, $from)))
            Average = [double]$average; Parts = $stretch.Parts
        }
    }
}

function Get-CAInvQuietRun {
    <#
    .SYNOPSIS
    The From of every -Run item that is a quiet stretch, not a gap: Graph has no non-interactive sign-in there either.
    .DESCRIPTION
    -Run holds runs of empty five-minute bins: From, To (exclusive) and Expected (the sign-ins it should hold). Graph
    is asked for one sign-in in at most 40 of them: the 20 that should hold the most, then the longest. A sign-in
    proves a gap, none proves a quiet stretch.

    A run that was not asked (older than Graph keeps, or past the 40) counts as quiet when a proven quiet stretch was
    at least as long and was expected to hold at least as many sign-ins: this tenant is that silent at times.
    Otherwise it stays a gap. When Graph cannot be read, every run stays a gap.

    -Confirmed, when given, receives the From of every run in which Graph does have a sign-in.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [object[]] $Run,
        [Parameter(Mandatory)] [datetimeoffset] $Start,
        [Parameter(Mandatory)] [datetimeoffset] $Now,
        [Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $GraphDays,
        [AllowNull()] [AllowEmptyCollection()] [System.Collections.Generic.List[int]] $Confirmed
    )
    Write-CAInvTrace 'helper Get-CAInvQuietRun'
    # One day less than Graph keeps: at the edge sign-ins are being removed, and an empty answer would prove nothing.
    $oldest = $Now.AddDays(1 - $GraphDays)
    $young = @($Run | Where-Object { $Start.AddMinutes(5 * $_.From) -ge $oldest })
    $most = @($young | Sort-Object -Property Expected -Descending | Select-Object -First 20)
    $mostFrom = @($most | ForEach-Object { $_.From })
    $longest = @($young | Where-Object { $_.From -notin $mostFrom } | Sort-Object -Property { $_.To - $_.From } -Descending | Select-Object -First (40 - $most.Count))
    $asked = @($most) + @($longest)
    if ($asked.Count -eq 0) { return }
    # Up to the last second before the next bin, which does have sign-ins.
    $ranges = @($asked | ForEach-Object { [pscustomobject]@{ From = $Start.AddMinutes(5 * $_.From); To = $Start.AddMinutes(5 * $_.To).AddSeconds(-1) } })
    try {
        Assert-CAInvSignInTenant
        $read = Read-CAInvSignInSlice -Kind NonInteractiveSample -Days $GraphDays -Range $ranges -Now $Now
    }
    catch {
        if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
        Write-CAInvTrace "gap check failed runs=$($Run.Count) error=$($_.Exception.Message)"
        return
    }
    $signIns = @{}
    foreach ($item in @($read.Stats.Ranges)) { $signIns[([datetimeoffset]$item.From).UtcTicks] = [long]$item.SignIns }
    if ($null -ne $Confirmed) {
        foreach ($item in $asked) { if ([long]$signIns[$Start.AddMinutes(5 * $item.From).UtcTicks] -gt 0) { $Confirmed.Add([int]$item.From) } }
    }
    # A run without an answer is not proven quiet.
    $quiet = @($asked | Where-Object { $key = $Start.AddMinutes(5 * $_.From).UtcTicks; $signIns.ContainsKey($key) -and $signIns[$key] -eq 0 })
    $askedFrom = @($asked | ForEach-Object { $_.From })
    $alike = @(foreach ($item in $Run) {
            if ($item.From -in $askedFrom) { continue }
            foreach ($known in $quiet) {
                if ($known.To - $known.From -ge $item.To - $item.From -and $known.Expected -ge $item.Expected) { $item; break }
            }
        })
    Write-CAInvTrace "gap check runs=$($Run.Count) asked=$($asked.Count) quiet=$($quiet.Count) alike=$($alike.Count)"
    @($quiet) + @($alike) | ForEach-Object { [int]$_.From }
}

function Get-CAInvExportStart {
    <#
    .SYNOPSIS
    The time from which the workspace is complete when its first record shows that the export started then, or $null.
    .DESCRIPTION
    An export that just started delivers only part of the sign-ins at first (measured: 43 percent missing over six hours,
    complete after about nine and a half), so the first 24 hours count as incomplete; 24 is the pack's own margin.
    The first record shows a start when it is more than a day after the window start, or when the table keeps the two
    days before the window that the queries read as well, but its first record is less than a day before the window.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [AllowNull()] [object] $FirstRecord,
        [Parameter(Mandatory)] [datetime] $WindowStart,
        [Parameter(Mandatory)] [int] $Days,
        # Days the table keeps; 0 when unknown.
        [int] $Retention = 0
    )
    if ($null -eq $FirstRecord) { return $null }
    $age = ([datetime]$FirstRecord - $WindowStart).TotalDays
    if ($age -gt 1 -or ($Retention -ge $Days + 2 -and $age -gt -1)) {
        Write-CAInvTrace "export start first-record-days-after-window-start=$([Math]::Round($age, 1).ToString([cultureinfo]::InvariantCulture))"
        return ([datetime]$FirstRecord).AddHours(24)
    }
    $null
}

function Split-CAInvImpactRange {
    <#
    .SYNOPSIS
    Cuts a range of five-minute bins into consecutive pieces that cover it exactly, for Graph reads.
    .DESCRIPTION
    The number of pieces is the largest of: the expected sign-ins divided by 5,000, the bins divided by one day
    (288), and one, and never more than the bins. Each piece is read on its own; five pieces run at a time.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [int] $From,
        [Parameter(Mandatory)] [int] $To,
        [double] $Expected = 0
    )
    $bins = $To - $From
    if ($bins -lt 1) { return }
    $pieces = [Math]::Max([Math]::Max([int][Math]::Ceiling($Expected / 5000), [int][Math]::Ceiling($bins / 288)), 1)
    $pieces = [Math]::Min($pieces, $bins)
    for ($i = 0; $i -lt $pieces; $i++) {
        [pscustomobject]@{
            From = $From + [int][Math]::Floor($bins * $i / $pieces)
            To   = $From + [int][Math]::Floor($bins * ($i + 1) / $pieces)
        }
    }
}
