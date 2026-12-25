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

    Returns Rows (condensed, like Read-CAInvSignIn; read-only), Recent (the part of it from Graph), Period (for a sentence: 'the last 90 days', 'the last
    30 days' or 'the last 30 days and 12 older days') and NotRead (the days that are missing and why, or $null).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    Write-CAInvTrace 'helper Read-CAInvSignInHistory'
    $recent = @(Read-CAInvSignIn)
    $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($days -le 30) { return [pscustomobject]@{ Rows = $recent; Recent = $recent; Period = "the last $days days"; NotRead = $null } }

    $older = (Get-CAInvRunStore -Name SignIn)['History']
    if (-not $older -or $older.Days -ne $days) {
        $now = [datetimeoffset]::UtcNow
        # The older days end exactly where the Graph read starts, so no sign-in is read twice or left out.
        $stats = Get-CAInvSignInReadStats -Kind Interactive
        $graphFrom = if ($stats -and $stats.From) { [datetimeoffset]$stats.From } else { $now.AddDays(-30) }
        $older = Read-CAInvOlderSignIn -From $now.AddDays(-$days) -To $graphFrom -Now $now
        $older.Days = $days
        Set-CAInvRunStoreEntry -Name SignIn -Key History -Value $older
    }
    $period = if ($older.Missing -eq 0) { "the last $days days" }
    elseif ($older.Missing -ge $older.Total) { 'the last 30 days' }
    else { "the last 30 days and $(Format-CAInvCount ($older.Total - $older.Missing) 'older day')" }
    [pscustomobject]@{ Rows = @($recent + $older.Rows); Recent = $recent; Period = $period; NotRead = $older.NotRead }
}

function Read-CAInvOlderSignIn {
    <#
    .SYNOPSIS
    The interactive sign-ins of [-From, -To), each UTC day from one source: the workspace, or else Defender.
    .DESCRIPTION
    Defender takes a day that the workspace does not hold, holds in part, or holds without an interactive sign-in while
    Defender has one. Returns Rows, Total (days), Missing (days that no source holds in full) and NotRead (those days
    and the reason, as a text).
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
    $defender = if ($open.Count -gt 0) { Get-CAInvDefenderDay -From $From -To $To } else { @{ Held = @{}; Reason = $null } }

    # Consecutive days from the same source are read together, at most five: the answer of one query has a size limit.
    $missing = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    $ranges = [System.Collections.Generic.List[object]]::new()
    $range = $null
    foreach ($key in $keys) {
        $inLaw = $law.Held[$key]
        $inDefender = $defender.Held[$key]
        $useDefender = $inDefender -and (-not $inLaw -or ($inDefender.Whole -and -not $inLaw.Whole) -or ($inLaw.Interactive -eq 0 -and $inDefender.Interactive -gt 0))
        $held = if ($useDefender) { $inDefender } else { $inLaw }
        if (-not $held -or -not $held.Whole) { [void]$missing.Add($key) }
        if (-not $held) { $range = $null; continue }
        $source = if ($useDefender) { 'Defender' } else { 'Log Analytics' }
        if (-not $range -or $range.Source -ne $source -or $range.Days.Count -ge 5) {
            $range = [pscustomobject]@{ Source = $source; Days = [System.Collections.Generic.List[string]]::new() }
            $ranges.Add($range)
        }
        $range.Days.Add($key)
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    $failed = [ordered]@{}
    $stack = [System.Collections.Generic.Stack[object]]::new()
    for ($i = $ranges.Count - 1; $i -ge 0; $i--) { $stack.Push($ranges[$i]) }
    $budget = @{ Sent = [System.Collections.Generic.Queue[datetime]]::new(); Count = 0; Max = 300 }
    while ($stack.Count -gt 0) {
        $range = $stack.Pop()
        # A source that refused once is not asked again: it would refuse every range.
        if (-not $failed.Contains($range.Source)) {
            $first = [datetimeoffset]::ParseExact($range.Days[0], 'yyyy-MM-dd', $culture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
            $last = $first.AddDays($range.Days.Count)
            try {
                $query = New-CAInvHistoryQuery -Source $range.Source -From $(if ($first -lt $From) { $From } else { $first }) -To $(if ($last -gt $To) { $To } else { $last })
                $answer = if ($range.Source -eq 'Defender') { Invoke-CAInvHistoryHunting -Query $query } else { Invoke-CAInvImpactQuery -Query $query -Budget $budget }
                foreach ($row in @(ConvertFrom-CAInvHistoryGroup -Group $answer)) { $rows.Add($row) }
                continue
            }
            catch {
                $message = $_.Exception.Message
                if ($range.Days.Count -gt 1 -and $message -match 'TOO_LARGE|PartialError|exceeded|excessive|too large|time ?out|timed out|TaskCanceled|E_RUNAWAY_QUERY|memory|\b504\b|An answer holds') {
                    Write-CAInvTrace "signin history split days=$($range.Days.Count) source=$($range.Source)"
                    $half = [int][Math]::Floor($range.Days.Count / 2)
                    $stack.Push([pscustomobject]@{ Source = $range.Source; Days = $range.Days.GetRange($half, $range.Days.Count - $half) })
                    $stack.Push([pscustomobject]@{ Source = $range.Source; Days = $range.Days.GetRange(0, $half) })
                    continue
                }
                $failed[$range.Source] = $message.TrimEnd('.')
            }
        }
        foreach ($key in $range.Days) { [void]$missing.Add($key) }
    }

    $note = $null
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
        $why = @(foreach ($source in 'Log Analytics', 'Defender') {
                $reason = if ($failed.Contains($source)) { $failed[$source] } elseif ($source -eq 'Defender') { $defender.Reason } else { $law.Reason }
                if (-not $reason) { $reason = if ($source -eq 'Defender') { 'no sign-ins on these days' } else { 'no sign-ins on these days, or a stop of ingestion that the workspace reported' } }
                "${source}: $reason."
            })
        $note = "No source proves that it holds all sign-ins of $shown (UTC), so these days are not fully assessed. $($why -join ' ')".Trim()
    }
    Write-CAInvTrace "signin history older days=$($keys.Count) missing=$($missing.Count) ranges=$($ranges.Count) rows=$($rows.Count)"
    @{ Rows = $rows.ToArray(); NotRead = $note; Missing = $missing.Count; Total = $keys.Count; Days = 0 }
}

function Get-CAInvWorkspaceDay {
    <#
    .SYNOPSIS
    The UTC days of [-From, -To) that the workspace holds: Held (day to Interactive and Whole) and Reason.
    .DESCRIPTION
    A day is held from the first interactive sign-in on when it has a sign-in of either kind: a day with only
    non-interactive ones is a quiet day, a day without any may be a gap. The day the log starts and a day touched by a
    stop that the workspace reported are held in part (Whole is false). Reason says why days can be missing.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [datetimeoffset] $From,
        [Parameter(Mandatory)] [datetimeoffset] $To,
        [Parameter(Mandatory)] [datetimeoffset] $Now
    )
    Write-CAInvTrace 'helper Get-CAInvWorkspaceDay'
    $out = @{ Held = @{}; Reason = $null }
    try {
        $window = Read-CAInvLogWindow
        if ($window.Source -ne 'Log Analytics') { $out.Reason = 'no workspace receives the sign-in logs'; return $out }
        if ('SignInLogs' -notin @($window.Categories)) { $out.Reason = 'the workspace does not receive SignInLogs'; return $out }
        $table = Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'SigninLogs'
        if ($table.Plan -and $table.Plan -ne 'Analytics') { $out.Reason = "the SigninLogs table is on the $($table.Plan) plan"; return $out }
        # Whole days, also at both ends: a few minutes of a day without a sign-in say nothing.
        $f = $From.UtcDateTime.ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture)
        $t = $To.UtcDateTime.AddDays(1).ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture)
        $tables = if ('NonInteractiveUserSignInLogs' -in @($window.Categories)) { 'union withsource=T SigninLogs, AADNonInteractiveUserSignInLogs' } else { 'SigninLogs | extend T = "SigninLogs"' }
        $counted = @(Read-CAInvLogAnalytics -Query @"
$tables
| where TimeGenerated >= datetime($f) - 2d and TimeGenerated < datetime($t) + 2d
| where CreatedDateTime >= datetime($f) and CreatedDateTime < datetime($t)
| summarize Interactive = countif(T == "SigninLogs"), Total = count() by Day = startofday(CreatedDateTime)
"@)
        $stops = @(try { (Read-CAInvIngestionLoss -Start $From -Now $Now).Stops } catch { Write-CAInvTrace "signin history stops not read error=$($_.Exception.Message)" })
        $out.Held = ConvertTo-CAInvHeldDay -Row $counted -From $From -StartsWith Interactive -Stop $stops
        $start = @($out.Held.Keys | Sort-Object)[0]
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
    can have started halfway. A start in the first two days of the window counts as a log that is older than the window:
    the same tolerance of one day as on the Policy impact page.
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
    $older = $false
    foreach ($item in @($Row | Where-Object { $null -ne $_ } | Sort-Object { ConvertTo-CAInvUtcDate $_.Day })) {
        $day = ConvertTo-CAInvUtcDate $item.Day
        if ($null -eq $day) { throw 'A count of sign-ins has no day.' }
        if ($null -eq $start) {
            if ([long]$item.$StartsWith -eq 0) { continue }
            $start = $day
            $older = $start -le $From.UtcDateTime.Date.AddDays(1)
            if ($older) { $held[$From.UtcDateTime.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)] = [pscustomobject]@{ Interactive = 0L; Whole = $true } }
        }
        if ([long]$item.Total -eq 0) { continue }
        $whole = ($day -ne $start -or $older) -and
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
            if ($failure -notin 'HTTP 401', 'HTTP 403', 'HTTP 429' -and $said -match 'time ?out|timed out|TaskCanceled|exceeded|excessive|too large|\b504\b') { throw "$failure, too large" }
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
    policy that did not apply: Evidence-02 names the cause from it. The Defender query travels in the address of a GET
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
        ' union p, (b | where not(Had) | extend E = dynamic([])) | extend P = strcat_array(array_sort_asc(E), make_string(10))' +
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
                if (-not $line) { continue }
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
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $History,
        [AllowNull()] [System.Collections.IDictionary] $Fact
    )
    Write-CAInvTrace 'helper Add-CAInvNotReadFact'
    $out = [ordered]@{}
    if ($Fact) { foreach ($key in $Fact.Keys) { $out[$key] = $Fact[$key] } }
    if ($History.NotRead) { $out['Not assessed'] = $History.NotRead }
    $out
}
