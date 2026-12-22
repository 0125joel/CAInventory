function Read-CAInvIngestionLoss {
    <#
    .SYNOPSIS
    The stops and drops of ingestion that the workspace itself reported, from the Operation table.
    .DESCRIPTION
    Returns Stops (From, To, Resumed, Cause) and Warnings (messages about the ingestion rate that do not say data was
    dropped). Learn, data collection troubleshoot and monitor workspace: a stop at the daily cap has status Warning or
    the text OverQuota, collection that starts again has status Succeeded, and a rate above the limit drops data. A
    message is also written at 80 percent of the rate limit; that is no loss. A stop without a later start ends after 24 hours at
    the latest, because the cap resets every day.

    The query names the Operation table and not the function _LogOperation, because the check for denied tables in
    Read-CAInvLogAnalytics looks for the table name in the query.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [datetimeoffset] $Start,
        [Parameter(Mandatory)] [datetimeoffset] $Now
    )
    Write-CAInvTrace 'helper Read-CAInvIngestionLoss'
    $from = $Start.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    # One day earlier as well: a stop just before the window can run into it.
    $query = @"
Operation
| where TimeGenerated >= datetime($from) - 1d
| where OperationCategory =~ "Data Collection Status" or Detail contains "OverQuota" or (OperationCategory =~ "Ingestion" and Detail contains "threshold")
| project TimeGenerated, OperationCategory, OperationStatus, Detail
| order by TimeGenerated asc
"@
    $stops = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[object]]::new()
    $open = $null
    foreach ($row in @(Read-CAInvLogAnalytics -Query $query)) {
        $when = ConvertTo-CAInvUtcDate (Get-CAInvProperty $row 'TimeGenerated')
        if ($null -eq $when) { throw 'Log Analytics returned an Operation row without a valid time.' }
        $detail = [string](Get-CAInvProperty $row 'Detail' '')
        $status = [string](Get-CAInvProperty $row 'OperationStatus' '')
        $isStatus = [string](Get-CAInvProperty $row 'OperationCategory' '') -eq 'Data Collection Status'
        # A stop that lasts longer than a day was not ended by the daily reset that belongs to it: close it first.
        if ($open -and $when -gt $open.From.AddHours(24)) { $open.To = $open.From.AddHours(24); $open = $null }
        if ($detail -match 'OverQuota' -or ($isStatus -and $status -eq 'Warning')) {
            if (-not $open) {
                $open = [pscustomobject]@{ From = $when; To = $null; Resumed = $false; Cause = 'Daily cap reached' }
                $stops.Add($open)
            }
        }
        elseif ($isStatus -and $status -eq 'Succeeded') {
            if ($open) { $open.To = $when; $open.Resumed = $true; $open = $null }
        }
        elseif ($detail -match 'threshold') {
            if ($detail -match 'dropped' -or ($detail -match '^The rate of data crossed the threshold' -and $detail -notmatch '\b80\b')) {
                $stops.Add([pscustomobject]@{ From = $when; To = $when; Resumed = $true; Cause = 'Ingestion rate limit reached, data dropped' })
            }
            else { $warnings.Add([pscustomobject]@{ At = $when; Detail = $detail }) }
        }
    }
    if ($open) { $open.To = $open.From.AddHours(24) }
    foreach ($stop in $stops) { if ($stop.To -gt $Now.UtcDateTime) { $stop.To = $Now.UtcDateTime } }
    [pscustomobject]@{
        # Before the window only a stop that is known to run into it counts.
        Stops    = [object[]]@($stops | Where-Object { $_.From -ge $Start.UtcDateTime -or ($_.Resumed -and $_.To -gt $Start.UtcDateTime) })
        Warnings = [object[]]@($warnings | Where-Object At -GE $Start.UtcDateTime)
    }
}

function Read-CAInvLogSilence {
    <#
    .SYNOPSIS
    The silent periods of the non-interactive sign-in log in the workspace, each held against Graph.
    .DESCRIPTION
    Returns JudgedFrom (UTC, or $null when the workspace holds no non-interactive sign-in), Proven (silent periods in
    which Graph does hold a sign-in) and Unknown (silent periods Graph could not confirm or deny). Both hold From and
    To in UTC, without a margin. A silent period in which Graph is silent too is a quiet period and is left out.

    The rule for a silent period is the one of the Policy impact page (Get-CAInvGapFromRun). The time before the export
    started and its first day are not judged, and neither are the last two hours, because ingestion runs behind.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 90)] [int] $Days,
        [Parameter(Mandatory)] [datetimeoffset] $Start,
        [Parameter(Mandatory)] [datetimeoffset] $Now,
        # Days the non-interactive table keeps, and days Graph keeps.
        [int] $Retention = 0,
        [ValidateRange(1, 30)] [int] $GraphDays = 7
    )
    Write-CAInvTrace 'helper Read-CAInvLogSilence'
    $from = $Start.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    $query = @"
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= datetime($from) - 2d
| where CreatedDateTime >= datetime($from) - 2d
| summarize Rows = count() by Bin = bin_at(CreatedDateTime, 5m, datetime($from))
"@
    $bins = @{}
    $first = $null
    foreach ($row in @(Read-CAInvLogAnalytics -Query $query)) {
        $bin = ConvertTo-CAInvUtcDate (Get-CAInvProperty $row 'Bin')
        $count = 0L
        if ($null -eq $bin -or -not [long]::TryParse([string](Get-CAInvProperty $row 'Rows' ''), [ref]$count) -or $count -lt 0) {
            throw 'Log Analytics returned a non-interactive sign-in count without a valid time or number.'
        }
        if ($null -eq $first -or $bin -lt $first) { $first = $bin }
        $index = [int][Math]::Floor(($bin - $Start.UtcDateTime).TotalMinutes / 5)
        $bins[$index] = $count + [long]$bins[$index]
    }
    if ($null -eq $first) { return [pscustomobject]@{ JudgedFrom = $null; Proven = @(); Unknown = @() } }

    $tail = $Days * 288 - 24
    $complete = Get-CAInvExportStart -FirstRecord $first -WindowStart $Start.UtcDateTime -Days $Days -Retention $Retention
    $judged = if ($null -ne $complete -and $complete -gt $first) { $complete } else { $first }
    $origin = [Math]::Max(0, [int][Math]::Ceiling(($judged - $Start.UtcDateTime).TotalMinutes / 5))
    $proven = [System.Collections.Generic.List[object]]::new()
    $unknown = [System.Collections.Generic.List[object]]::new()
    if ($origin -lt $tail) {
        $runs = [System.Collections.Generic.List[object]]::new()
        for ($bin = $origin; $bin -lt $tail; $bin++) {
            if ([long]$bins[$bin] -ne 0) { continue }
            $runStart = $bin
            while ($bin -lt $tail -and [long]$bins[$bin] -eq 0) { $bin++ }
            $runs.Add([pscustomobject]@{ From = $runStart; To = $bin })
        }
        $rule = @{ Bins = $bins; BinCount = $tail; ActiveHours = @{}; FirstBin = $origin }
        $found = @(Get-CAInvGapFromRun -Run $runs.ToArray() @rule)
        $confirmed = [System.Collections.Generic.List[int]]::new()
        if ($found.Count -gt 0) {
            $asked = @(foreach ($gap in $found) { foreach ($part in $gap.Parts) { [pscustomobject]@{ From = $part.From; To = $part.To; Expected = $gap.Average * ($part.To - $part.From) } } })
            $quiet = @(Get-CAInvQuietRun -Run $asked -Start $Start -Now $Now -GraphDays $GraphDays -Confirmed $confirmed)
            if ($quiet.Count -gt 0) { $found = @(Get-CAInvGapFromRun -Run @($runs | Where-Object { $_.From -notin $quiet }) @rule) }
        }
        foreach ($gap in $found) {
            $seen = @($gap.Parts | Where-Object { $_.From -in $confirmed })
            $parts = if ($seen.Count -gt 0) { $seen } else { @($gap.Parts) }
            $period = [pscustomobject]@{
                From = $Start.UtcDateTime.AddMinutes(5 * ($parts | Measure-Object -Property From -Minimum).Minimum)
                To   = $Start.UtcDateTime.AddMinutes(5 * ($parts | Measure-Object -Property To -Maximum).Maximum)
            }
            if ($seen.Count -gt 0) { $proven.Add($period) } else { $unknown.Add($period) }
        }
    }
    [pscustomobject]@{
        JudgedFrom = $Start.UtcDateTime.AddMinutes(5 * $origin)
        Proven     = [object[]]@($proven)
        Unknown    = [object[]]@($unknown)
    }
}
