# The interactive sign-ins older than Graph keeps: from Log Analytics, and from Microsoft Defender for the days the
# workspace does not hold.

function Read-CAInvSignInHistory {
    <#
    .SYNOPSIS
    The interactive user sign-ins of the last CAInventory.LookbackDays days, and the days that no source proves to hold.
    .DESCRIPTION
    The last 30 days come from Graph (Read-CAInvSignIn), which is complete. Older days come from Log Analytics, and from
    Microsoft Defender for the days the workspace does not hold (Read-CAInvOlderSignIn). A problem with an older day
    never stops the check: the day is named, and is not taken as a day without sign-ins. Kept for the run.

    Returns Rows (condensed, like Read-CAInvSignIn; read-only), Recent (the part of it from Graph), Period (for a
    sentence: 'the last 90 days', 'the last 30 days' or 'the last 30 days and 12 older days, 3 in part'), NotRead (the
    days that are missing and why, or $null) and NoPolicy (how many older sign-ins come from a log that does not hold
    their policies; those rows have CAInvNoPolicy, and say nothing about Conditional Access).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    Write-CAInvTrace 'helper Read-CAInvSignInHistory'
    $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    # A number that is not allowed stops here as well, before anything is read.
    if ($days -le 30 -or $days -gt 90) {
        $recent = @(Read-CAInvSignIn)
        return [pscustomobject]@{ Rows = $recent; Recent = $recent; Period = "the last $days days"; NotRead = $null; NoPolicy = 0 }
    }

    $older = (Get-CAInvRunStore -Name SignIn)['History']
    $readOlder = -not $older -or $older.Days -ne $days
    # Graph, Log Analytics and Defender each have a limit of their own, so the older days do not have to wait for Graph.
    $started = if ($readOlder) { Start-CAInvSignInRead } else { $null }
    try {
        if (-not $started) { $recent = @(Read-CAInvSignIn) }
        if ($readOlder) {
            $now = [datetimeoffset]::UtcNow
            # The older days end exactly where the Graph read starts, so no sign-in is read twice or left out.
            $stats = if ($started) { $null } else { Get-CAInvSignInReadStats -Kind Interactive }
            $graphFrom = if ($started) { $started.Start } elseif ($stats -and $stats.From) { [datetimeoffset]$stats.From } else { $now.AddDays(-30) }
            $older = Read-CAInvOlderSignIn -From $now.AddDays(-$days) -To $graphFrom -Now $now
            $older.Days = $days
            Set-CAInvRunStoreEntry -Name SignIn -Key History -Value $older
        }
        if ($started) { $recent = @(Read-CAInvSignIn -Started $started) }
    }
    finally { if ($started) { Stop-CAInvSignInSlice -Pending $started } }
    $period = if ($older.Missing -eq 0) { "the last $days days" }
    elseif ($older.Read -eq 0) { 'the last 30 days' }
    else { "the last 30 days and $(Format-CAInvCount $older.Read 'older day')$(if ($older.InPart -gt 0) { ", $($older.InPart) in part" })" }
    [pscustomobject]@{ Rows = @($recent + $older.Rows); Recent = $recent; Period = $period; NotRead = $older.NotRead; NoPolicy = (Measure-CAInvSignIn @($older.Rows | Where-Object CAInvNoPolicy)) }
}

function Read-CAInvOlderSignIn {
    <#
    .SYNOPSIS
    The interactive sign-ins of [-From, -To), each UTC day from one source: the workspace, or else Defender.
    .DESCRIPTION
    Defender takes a day that the workspace does not hold, holds in part, or holds without an interactive sign-in while
    Defender has one, and a day that the workspace holds but does not answer for. Returns Rows, Total (days), Read (days
    that were read), InPart (those of them that are not complete), Missing (days that are not complete or not read) and
    NotRead (the missing days and the reason, as a text).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [datetimeoffset] $From,
        [Parameter(Mandatory)] [datetimeoffset] $To,
        [Parameter(Mandatory)] [datetimeoffset] $Now
    )
    Write-CAInvTrace 'helper Read-CAInvOlderSignIn'
    $culture = [cultureinfo]::InvariantCulture
    $keys = @(for ($day = $From.UtcDateTime.Date; $day -lt $To.UtcDateTime; $day = $day.AddDays(1)) { $day.ToString('yyyy-MM-dd', $culture) })

    $law = Get-CAInvWorkspaceDay -From $From -To $To -Now $Now
    $open = @($keys | Where-Object { -not $law.Held[$_] -or -not $law.Held[$_].Whole -or $law.Held[$_].Interactive -eq 0 })
    $defender = if ($open.Count -gt 0) { Get-CAInvDefenderDay -From $From -To $To } else { $null }

    # Consecutive days from the same source are read together, at most five: the answer of one query has a size limit.
    $missing = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    $ranges = [System.Collections.Generic.List[object]]::new()
    $range = $null
    foreach ($key in $keys) {
        $inLaw = $law.Held[$key]
        $inDefender = if ($defender) { $defender.Held[$key] } else { $null }
        $useDefender = $inDefender -and (-not $inLaw -or ($inDefender.Whole -and -not $inLaw.Whole) -or ($inLaw.Interactive -eq 0 -and $inDefender.Interactive -gt 0))
        $held = if ($useDefender) { $inDefender } else { $inLaw }
        if (-not $held -or -not $held.Whole) { [void]$missing.Add($key) }
        if (-not $held) { $range = $null; continue }
        $source = if ($useDefender) { 'Defender' } else { 'Log Analytics' }
        $start = [datetimeoffset]::ParseExact($key, 'yyyy-MM-dd', $culture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
        $end = $start.AddDays(1)
        if (-not $range -or $range.Source -ne $source -or ($start.UtcDateTime - $range.From.UtcDateTime.Date).TotalDays -ge 5) {
            $range = [pscustomobject]@{ Source = $source; From = $(if ($start -lt $From) { $From } else { $start }); To = $end }
            $ranges.Add($range)
        }
        $range.To = if ($end -gt $To) { $To } else { $end }
    }
    $fromLaw = $false

    $rows = [System.Collections.Generic.List[object]]::new()
    $read = [System.Collections.Generic.HashSet[string]]::new()
    $failed = @{}
    # The most hours to ask a source for at once: less after an answer that was too large, but never less than a day,
    # so one busy day does not cut up the others.
    $most = @{ 'Log Analytics' = 120; Defender = 120 }
    $slow = @{ 'Log Analytics' = 0; Defender = 0 }
    $stack = [System.Collections.Generic.Stack[object]]::new()
    for ($i = $ranges.Count - 1; $i -ge 0; $i--) { $stack.Push($ranges[$i]) }
    $budget = @{ Sent = [System.Collections.Generic.Queue[datetime]]::new(); Count = 0; Max = 300 }
    while ($stack.Count -gt 0) {
        $range = $stack.Pop()
        $days = @(for ($day = $range.From.UtcDateTime.Date; $day -lt $range.To.UtcDateTime; $day = $day.AddDays(1)) { $day.ToString('yyyy-MM-dd', $culture) })
        # A source that refused once is not asked again: it would refuse every range.
        if (-not $failed.ContainsKey($range.Source)) {
            $hours = [int][Math]::Ceiling(($range.To - $range.From).TotalHours)
            $split = $hours -gt $most[$range.Source]
            if (-not $split) {
                try {
                    $query = New-CAInvHistoryQuery -Source $range.Source -From $range.From -To $range.To
                    $answer = if ($range.Source -eq 'Defender') { Invoke-CAInvHistoryHunting -Query $query } else { Invoke-CAInvImpactQuery -Query $query -Budget $budget }
                    foreach ($row in @(ConvertFrom-CAInvHistoryGroup -Group $answer)) { $rows.Add($row) }
                    foreach ($key in $days) { [void]$read.Add($key) }
                    if ($range.Source -eq 'Log Analytics') { $fromLaw = $true }
                    continue
                }
                catch {
                    $message = $_.Exception.Message
                    # A query that runs out of time costs minutes, so after five of those the source is left alone.
                    if ($message -match 'time ?out|timed out|TaskCanceled|\b504\b') { $slow[$range.Source]++ }
                    $split = $hours -gt 1 -and $slow[$range.Source] -le 5 -and $message -match 'TOO_LARGE|PartialError|exceeded|excessive|too large|time ?out|timed out|TaskCanceled|E_RUNAWAY_QUERY|memory|\b504\b|An answer holds'
                    if (-not $split) { $failed[$range.Source] = $message.TrimEnd('.') }
                    Write-CAInvTrace "signin history source=$($range.Source) hours=$hours split=$split slow=$($slow[$range.Source]) error=$message"
                }
            }
            if ($split) {
                # In whole days as long as there are several, so a day stays one question where it can.
                $half = if ($days.Count -gt 1) { [datetimeoffset]::new($range.From.UtcDateTime.Date.AddDays([int][Math]::Ceiling($days.Count / 2)), [timespan]::Zero) } else { $range.From.AddHours([int][Math]::Ceiling($hours / 2)) }
                $most[$range.Source] = [Math]::Max(24, [Math]::Min($most[$range.Source], [int][Math]::Ceiling([Math]::Max(($half - $range.From).TotalHours, ($range.To - $half).TotalHours))))
                $stack.Push([pscustomobject]@{ Source = $range.Source; From = $half; To = $range.To })
                $stack.Push([pscustomobject]@{ Source = $range.Source; From = $range.From; To = $half })
                continue
            }
        }
        # What the workspace holds but does not answer for, Defender may still have.
        if ($range.Source -eq 'Log Analytics' -and -not $defender) { $defender = Get-CAInvDefenderDay -From $From -To $To }
        $next = $null
        foreach ($key in $days) {
            $held = if ($range.Source -eq 'Log Analytics') { $defender.Held[$key] } else { $null }
            if (-not $held -or -not $held.Whole) { [void]$missing.Add($key) }
            if (-not $held) { $next = $null; continue }
            $start = [datetimeoffset]::ParseExact($key, 'yyyy-MM-dd', $culture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
            $end = $start.AddDays(1)
            if (-not $next) {
                $next = [pscustomobject]@{ Source = 'Defender'; From = $(if ($start -lt $range.From) { $range.From } else { $start }); To = $end }
                $stack.Push($next)
            }
            $next.To = if ($end -gt $range.To) { $range.To } else { $end }
        }
    }

    $note = [System.Collections.Generic.List[string]]::new()
    if ($missing.Count -gt 0) {
        $spans = [System.Collections.Generic.List[string]]::new()
        $first = $null
        $last = $null
        foreach ($key in $keys) {
            if ($missing.Contains($key)) { if (-not $first) { $first = $key }; $last = $key }
            if ($first -and (-not $missing.Contains($key) -or $key -eq $keys[-1])) {
                $spans.Add($(if ($first -eq $last) { $first } else { "$first to $last" }))
                $first = $null
            }
        }
        $shown = @($spans | Select-Object -First 5) -join ', '
        if ($spans.Count -gt 5) { $shown += " and $(Format-CAInvCount ($spans.Count - 5) 'more period')" }
        # Both why a day is not there and why a query failed; the failure last, because its technical part is cut off.
        $lawWhy = if ($law.Reason -or $failed['Log Analytics']) { @($law.Reason, $failed['Log Analytics'] | Where-Object { $_ }) -join '; ' } else { 'no interactive sign-ins on these days, or a stop of ingestion that the workspace reported' }
        $defenderWhy = if ($defender.Reason -or $failed['Defender']) { @($defender.Reason, $failed['Defender'] | Where-Object { $_ }) -join '; ' } else { 'no sign-ins on these days' }
        # A reason ends before the technical part of an answer.
        $lawWhy, $defenderWhy = $lawWhy, $defenderWhy -replace '(?s):?\s*\{.*$', '' -replace '\.$', ''
        $note.Add("No source proves that it holds all sign-ins of $shown (UTC), so these days are not fully assessed. Log Analytics: $lawWhy. Defender: $defenderWhy.")
    }
    if ($law.StopError -and $fromLaw) { $note.Add("Whether the workspace stopped collecting is not known for every older day ($($law.StopError -replace '(?s):?\s*\{.*$', '')), so a day on which it did can be missing here.") }
    $inPart = @($read | Where-Object { $missing.Contains($_) }).Count
    Write-CAInvTrace "signin history older days=$($keys.Count) read=$($read.Count) in-part=$inPart missing=$($missing.Count) queries=$($budget.Count) rows=$($rows.Count)"
    @{ Rows = $rows.ToArray(); NotRead = $(if ($note.Count -gt 0) { $note -join ' ' }); Missing = $missing.Count; Read = $read.Count; InPart = $inPart; Total = $keys.Count; Days = 0 }
}

function Get-CAInvWorkspaceDay {
    <#
    .SYNOPSIS
    The UTC days of [-From, -To) that the workspace holds: Held (day to Interactive and Whole) and Reason.
    .DESCRIPTION
    A day is held from the first interactive sign-in on when it has a sign-in of either kind: a day with only
    non-interactive ones is a quiet day, a day without any may be a gap. The day the log starts and a day touched by a
    stop that the workspace reported are held in part (Whole is false). Reason says why days can be missing, StopError
    why the reported stops are not known for all those days: not read, or kept for a shorter time than the sign-ins.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [datetimeoffset] $From,
        [Parameter(Mandatory)] [datetimeoffset] $To,
        [Parameter(Mandatory)] [datetimeoffset] $Now
    )
    Write-CAInvTrace 'helper Get-CAInvWorkspaceDay'
    $out = @{ Held = @{}; Reason = $null; StopError = $null }
    try {
        $window = Read-CAInvLogWindow
        if ($window.Source -ne 'Log Analytics') { $out.Reason = 'no workspace receives the sign-in logs'; return $out }
        if ('SignInLogs' -notin @($window.Categories)) { $out.Reason = 'the workspace does not receive SignInLogs'; return $out }
        $table = Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'SigninLogs'
        if ($table.Plan -and $table.Plan -ne 'Analytics') { $out.Reason = "the SigninLogs table is on the $($table.Plan) plan"; return $out }
        # Whole days, also at both ends: a few minutes of a day without a sign-in say nothing.
        $f = $From.UtcDateTime.ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture)
        $t = $To.UtcDateTime.AddDays(1).ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture)
        # The non-interactive table only tells a quiet day from a gap. It can be on another plan, or closed to this
        # account, and one table that cannot be read fails the whole query, so then SigninLogs is counted alone.
        $both = 'NonInteractiveUserSignInLogs' -in @($window.Categories) -and
            $(try { (Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'AADNonInteractiveUserSignInLogs').Plan -in '', 'Analytics' } catch { $false })
        $rest = @"
| where TimeGenerated >= datetime($f) - 2d and TimeGenerated < datetime($t) + 2d
| where CreatedDateTime >= datetime($f) and CreatedDateTime < datetime($t)
| summarize Interactive = countif(T == "SigninLogs"), Total = count() by Day = startofday(CreatedDateTime)
"@
        $counted = $null
        if ($both) {
            try { $counted = @(Read-CAInvLogAnalytics -Query "union withsource=T SigninLogs, AADNonInteractiveUserSignInLogs`n$rest") }
            catch { Write-CAInvTrace "signin history non-interactive not counted error=$($_.Exception.Message)" }
        }
        if ($null -eq $counted) { $counted = @(Read-CAInvLogAnalytics -Query "SigninLogs | extend T = `"SigninLogs`"`n$rest") }
        $stops = @(try { (Read-CAInvIngestionLoss -Start $From -Now $Now).Stops } catch { $out.StopError = $_.Exception.Message.TrimEnd('.'); Write-CAInvTrace "signin history stops not read error=$($out.StopError)" })
        $out.Held = ConvertTo-CAInvHeldDay -Row $counted -From $From -StartsWith Interactive -Stop $stops
        $start = @($out.Held.Keys | Sort-Object)[0]
        if ($start -and -not $out.StopError) {
            try {
                $first = [datetimeoffset]::ParseExact($start, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
                if ($first -lt $From) { $first = $From }
                $kept = (Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'Operation').Retention
                if ($kept -lt [Math]::Floor(($Now - $first).TotalDays)) { $out.StopError = "it keeps its own messages, table Operation, for $kept days" }
            }
            catch { $out.StopError = $_.Exception.Message.TrimEnd('.') }
        }
        if (-not $start) { $out.Reason = 'the SigninLogs table holds no sign-ins this old' }
        elseif ($table.Retention -lt ($Now - $From).TotalDays) { $out.Reason = "the SigninLogs table keeps $($table.Retention) days" }
        elseif ($start -gt $f.Substring(0, 10)) { $out.Reason = "the first sign-in in the SigninLogs table is from $start" }
    }
    catch { $out.Held = @{}; $out.Reason = $_.Exception.Message.TrimEnd('.') }
    $out
}

function Get-CAInvDefenderDay {
    <#
    .SYNOPSIS
    The UTC days of [-From, -To) that Defender holds: Held (day to Interactive and Whole) and Reason.
    .DESCRIPTION
    Defender keeps both kinds of sign-in in one table, so its log starts at the first sign-in of either kind. How far it
    goes back differs per license (Learn, advanced hunting), so it is asked and not assumed.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [datetimeoffset] $From, [Parameter(Mandatory)] [datetimeoffset] $To)
    Write-CAInvTrace 'helper Get-CAInvDefenderDay'
    $out = @{ Held = @{}; Reason = $null }
    if (-not (Test-CAInvHuntingScope)) { $out.Reason = 'the connection has no ThreatHunting.Read.All'; return $out }
    try {
        Assert-CAInvSignInTenant
        # Whole days, also at both ends: a few minutes of a day without a sign-in say nothing.
        $f = $From.UtcDateTime.ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture)
        $t = $To.UtcDateTime.AddDays(1).ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture)
        $counted = Invoke-CAInvHistoryHunting -Query "EntraIdSignInEvents|where Timestamp>=datetime($f) and Timestamp<datetime($t)|summarize Interactive=countif(LogonType has `"interactiveUser`"),Total=count() by Day=startofday(Timestamp)"
        $out.Held = ConvertTo-CAInvHeldDay -Row $counted -From $From -StartsWith Total
        $start = @($out.Held.Keys | Sort-Object)[0]
        if (-not $start) { $out.Reason = 'it holds no sign-ins this old' }
        elseif ($start -gt $f.Substring(0, 10)) { $out.Reason = "its first sign-in is from $start" }
    }
    catch { $out.Held = @{}; $out.Reason = $_.Exception.Message.TrimEnd('.') }
    $out
}

function ConvertTo-CAInvHeldDay {
    <#
    .SYNOPSIS
    Counts per day (Day, Interactive, Total) as the days a log holds: day to Interactive and Whole.
    .DESCRIPTION
    The log starts on the first day with a sign-in in the column -StartsWith. That day is held in part, because the log
    can have started halfway, unless it is the first day of the window: a log usually is older than that.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [datetimeoffset] $From,
        [Parameter(Mandatory)] [ValidateSet('Interactive', 'Total')] [string] $StartsWith,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Stop
    )
    Write-CAInvTrace 'helper ConvertTo-CAInvHeldDay'
    $held = @{}
    $start = $null
    foreach ($item in @($Row | Where-Object { $null -ne $_ } | Sort-Object { ConvertTo-CAInvUtcDate $_.Day })) {
        $day = ConvertTo-CAInvUtcDate $item.Day
        if ($null -eq $day) { throw 'A count of sign-ins has no day.' }
        if ($null -eq $start) {
            if ([long]$item.$StartsWith -eq 0) { continue }
            $start = $day
        }
        if ([long]$item.Total -eq 0) { continue }
        $whole = ($day -ne $start -or $day -le $From.UtcDateTime.Date) -and
            @($Stop | Where-Object { $_ -and $_.From -lt $day.AddDays(1) -and $_.To -ge $day }).Count -eq 0
        $held[$day.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)] = [pscustomobject]@{ Interactive = [long]$item.Interactive; Whole = $whole }
    }
    $held
}

function Invoke-CAInvHistoryHunting {
    <#
    .SYNOPSIS
    Runs one hunting query over the last 90 days and returns its rows. Throws a short text when Defender refuses.
    .DESCRIPTION
    Without timespan Defender answers for 30 days only (measured). A 400, 500, 502 or 503 can pass by itself (measured), so
    it gets a second try after ten seconds; a refusal does not, because all hunting in a tenant shares one quota.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Query)
    Write-CAInvTrace 'helper Invoke-CAInvHistoryHunting'
    $uri = "beta/security/getRunHuntingQuery(query='" + [uri]::EscapeDataString($Query) + "',timespan='P90D')"
    for ($attempt = 0; ; $attempt++) {
        try { $text = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Json -ErrorAction Stop; break }
        catch {
            $said = "$($_.Exception.Message) $($_.ErrorDetails.Message)"
            $failure = Get-CAInvHuntingError -ErrorRecord $_ -Name (Get-CAInvHuntingStatusName)
            Write-CAInvTrace "signin history hunting refused=$failure attempt=$attempt"
            # The caller reads fewer days at a time when the text speaks of a limit of the query.
            if ($failure -notin 'HTTP 401', 'HTTP 403', 'HTTP 429') {
                if ($failure -eq 'HTTP 504' -or $said -match 'time ?out|timed out|TaskCanceled|\b504\b') { throw "$failure, timed out" }
                if ($said -match 'exceeded|excessive|too large') { throw "$failure, too large" }
            }
            if ($attempt -ge 1 -or $failure -notin 'HTTP 400', 'HTTP 500', 'HTTP 502', 'HTTP 503') { throw $failure }
            Start-Sleep -Seconds 10
        }
    }
    $answer = $text | ConvertFrom-Json
    if ($null -eq $answer -or $null -eq $answer.PSObject.Properties['results']) { throw 'Defender gave no results' }
    , @($answer.results)
}

function New-CAInvHistoryQuery {
    <#
    .SYNOPSIS
    The KQL that condenses the interactive sign-ins of [-From, -To), for Log Analytics or for Defender.
    .DESCRIPTION
    One row per group of sign-ins that are equal in every field a check reads, with the time of each, and a total from
    the same data. Both sources hold some sign-ins twice, so each id counts once. Every policy result is kept, also of a
    policy that did not apply: Evidence-02 names the cause from it. P is - when the log does not hold the policies: a
    sign-in without a policy has an empty list there (measured), and no list at all when a transformation left the column
    out (Learn, Conditional Access insights and reporting). The Defender query travels in the address of a GET
    request, which refuses a line break, a backslash and a / (measured), so tab and line feed come from make_string.
    Defender has no text for an error code.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateSet('Log Analytics', 'Defender')] [string] $Source,
        [Parameter(Mandatory)] [datetimeoffset] $From,
        [Parameter(Mandatory)] [datetimeoffset] $To
    )
    Write-CAInvTrace 'helper New-CAInvHistoryQuery'
    $f = $From.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    $t = $To.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    $base = if ($Source -eq 'Defender') {
        'EntraIdSignInEvents | where Timestamp >= datetime({f}) and Timestamp < datetime({t}) | where LogonType has "interactiveUser" | summarize arg_max(ReportId, *) by RequestId' +
        ' | project At = Timestamp, UserId = AccountObjectId, Upn = AccountUpn, AppId = ApplicationId, App = Application, Resource = ResourceDisplayName, Client = ClientAppUsed, OS = OSPlatform, Land = Country, Code = tostring(ErrorCode), Reason = "", CA = todynamic(ConditionalAccessPolicies)'
    }
    else {
        'SigninLogs | where TimeGenerated >= datetime({f}) - 2d and TimeGenerated < datetime({t}) + 2d | where CreatedDateTime >= datetime({f}) and CreatedDateTime < datetime({t}) | summarize arg_max(TimeGenerated, *) by Id' +
        ' | project At = CreatedDateTime, UserId, Upn = UserPrincipalName, AppId, App = AppDisplayName, Resource = ResourceDisplayName, Client = ClientAppUsed, OS = tostring(todynamic(DeviceDetail).operatingSystem), Land = tostring(todynamic(LocationDetails).countryOrRegion), Code = tostring(ResultType), Reason = tostring(todynamic(Status).failureReason), CA = todynamic(ConditionalAccessPolicies)'
    }
    $query = 'let b = materialize({base} | extend Had = coalesce(array_length(CA), 0) > 0);' +
        ' let p = b | where Had | mv-apply e = CA to typeof(dynamic) on (summarize E = make_list(strcat(tostring(e.id), make_string(9), tostring(e.result), make_string(9), tostring(e.displayName))));' +
        ' union p, (b | where not(Had) | extend E = dynamic([])) | extend P = iff(isnull(array_length(CA)), "-", strcat_array(array_sort_asc(E), make_string(10)))' +
        ' | summarize N = count(), Times = make_list(At) by UserId, Upn, AppId, App, Resource, Client, OS, Land, Code, Reason, P | extend Kind = "group"' +
        ' | union (b | summarize N = count() | extend Kind = "total")'
    $query = $query.Replace('{base}', $base).Replace('{f}', $f).Replace('{t}', $t)
    # The address has a limited length, so the Defender query goes without the spaces it does not need.
    if ($Source -eq 'Defender') { $query = $query -replace '\s*\|\s*', '|' -replace ' (=|>=|<) ', '$1' -replace ',\s+', ',' }
    $query
}

function ConvertFrom-CAInvHistoryGroup {
    <#
    .SYNOPSIS
    Turns the answer of New-CAInvHistoryQuery into rows shaped like a condensed Graph sign-in (Read-CAInvSignInSlice).
    .DESCRIPTION
    Throws when the groups do not add up to the total of the same data, as in an answer that was cut off.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Group)
    Write-CAInvTrace 'helper ConvertFrom-CAInvHistoryGroup'
    $total = $null
    $sum = 0L
    foreach ($item in $Group) { if ($item.Kind -eq 'total') { $total = [long]$item.N } else { $sum += [long]$item.N } }
    if ($null -eq $total -or $total -ne $sum) { throw "An answer holds $sum of $total sign-ins" }
    foreach ($item in $Group) {
        if ($item.Kind -ne 'group') { continue }
        # Log Analytics returns a list as JSON text, Defender as a list.
        $times = if ($item.Times -is [string]) { ConvertFrom-Json -InputObject $item.Times } else { $item.Times }
        $moments = [datetime[]]@($times | ForEach-Object { ConvertTo-CAInvUtcDate $_ } | Sort-Object)
        $code = 0
        if ($moments.Count -ne [long]$item.N -or -not [int]::TryParse([string]$item.Code, [ref]$code)) { throw 'A group of sign-ins has no valid time or error code' }
        $policies = [object[]]@(foreach ($line in ([string]$item.P -split "`n")) {
                if ($line -in '', '-') { continue }
                $part = $line -split "`t", 3
                [pscustomobject]@{ id = $part[0]; displayName = $part[2]; result = $part[1] }
            })
        [pscustomobject]@{
            createdDateTime                  = $moments[-1]
            appId                            = [string]$item.AppId
            appDisplayName                   = [string]$item.App
            clientAppUsed                    = [string]$item.Client
            appliedConditionalAccessPolicies = $policies
            status                           = [pscustomobject]@{ errorCode = $code; failureReason = [string]$item.Reason }
            userId                           = [string]$item.UserId
            userPrincipalName                = [string]$item.Upn
            deviceDetail                     = [pscustomobject]@{ operatingSystem = [string]$item.OS }
            location                         = [pscustomobject]@{ countryOrRegion = [string]$item.Land }
            resourceDisplayName              = [string]$item.Resource
            CAInvNoPolicy                    = [string]$item.P -eq '-'
            CAInvSignInCount                 = [int]$item.N
            CAInvFirstSeen                   = $moments[0]
            CAInvTimes                       = [long[]]@($moments | ForEach-Object { $_.Ticks })
        }
    }
}

function Add-CAInvNotReadFact {
    <#
    .SYNOPSIS
    The facts of a result, with the days of Read-CAInvSignInHistory that are not fully assessed when there are any.
    .DESCRIPTION
    With -Policy also the older sign-ins whose policies the log does not hold, for a check that reads those.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $History,
        [AllowNull()] [System.Collections.IDictionary] $Fact,
        [switch] $Policy
    )
    Write-CAInvTrace 'helper Add-CAInvNotReadFact'
    $out = [ordered]@{}
    if ($Fact) { foreach ($key in $Fact.Keys) { $out[$key] = $Fact[$key] } }
    if ($History.NotRead) { $out['Not assessed'] = $History.NotRead }
    if ($Policy -and $History.NoPolicy -gt 0) {
        $out['Policies not stored'] = "For $(Format-CAInvCount $History.NoPolicy 'sign-in') older than 30 days the log does not hold the Conditional Access policies, for example because a transformation leaves them out. Whether a policy applied to them is not assessed."
    }
    $out
}
