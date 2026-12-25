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
    $last = $null
    foreach ($row in @(Read-CAInvLogAnalytics -Query $query)) {
        $when = ConvertTo-CAInvUtcDate (Get-CAInvProperty $row 'TimeGenerated')
        if ($null -eq $when) { throw 'Log Analytics returned an Operation row without a valid time.' }
        $detail = [string](Get-CAInvProperty $row 'Detail' '')
        $status = [string](Get-CAInvProperty $row 'OperationStatus' '')
        $isStatus = [string](Get-CAInvProperty $row 'OperationCategory' '') -eq 'Data Collection Status'
        # The cap resets every day, so a stop ends at most 24 hours after its last message.
        if ($open -and $when -gt $last.AddHours(24)) { $open.To = $last.AddHours(24); $open = $null }
        if ($detail -match 'OverQuota' -or ($isStatus -and $status -eq 'Warning')) {
            if (-not $open) {
                $open = [pscustomobject]@{ From = $when; To = $null; Resumed = $false; Cause = 'Daily cap reached' }
                $stops.Add($open)
            }
            $last = $when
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
    if ($open) { $open.To = $last.AddHours(24) }
    foreach ($stop in $stops) { if ($stop.To -gt $Now.UtcDateTime) { $stop.To = $Now.UtcDateTime } }
    # Before the window only a stop that is known to run into it counts.
    $inWindow = @($stops | Where-Object { $_.From -ge $Start.UtcDateTime -or ($_.Resumed -and $_.To -gt $Start.UtcDateTime) })
    $warned = @($warnings | Where-Object At -GE $Start.UtcDateTime)
    Write-CAInvTrace "ingestion loss stops=$($inWindow.Count) warnings=$($warned.Count)"
    [pscustomobject]@{ Stops = [object[]]$inWindow; Warnings = [object[]]$warned }
}

function Read-CAInvLogSilence {
    <#
    .SYNOPSIS
    The silent periods of the non-interactive sign-in log in the workspace, each held against Graph.
    .DESCRIPTION
    Returns JudgedFrom (UTC, or $null when the workspace holds no non-interactive sign-in), Proven (silent periods in
    which Graph does hold a sign-in), Unknown (silent periods Graph could not confirm or deny), AssessedFrom (UTC, from
    when Graph could be asked) and Assumed. Proven and
    Unknown hold From and To in UTC, without a margin. A silent period in which Graph is silent too is a quiet period
    and is left out. Graph is asked about at most 40 periods; Assumed counts the smaller ones that were taken as quiet
    because Graph confirmed a longer one with more expected sign-ins (Get-CAInvQuietRun). That is only done for days
    Graph still keeps: an older silent period is not assessed and is in none of the lists.

    -Explained holds the reported stops (From, To): that time, with half an hour before and three hours after it, is
    not judged again.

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
        [ValidateRange(1, 30)] [int] $GraphDays = 7,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Explained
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
    if ($null -eq $first) {
        Write-CAInvTrace 'log silence no records'
        return [pscustomobject]@{ JudgedFrom = $null; AssessedFrom = $null; Proven = @(); Unknown = @(); Assumed = 0 }
    }

    $tail = $Days * 288 - 24
    $complete = Get-CAInvExportStart -FirstRecord $first -WindowStart $Start.UtcDateTime -Days $Days -Retention $Retention
    $judged = if ($null -ne $complete -and $complete -gt $first) { $complete } else { $first }
    $origin = [Math]::Max(0, [int][Math]::Ceiling(($judged - $Start.UtcDateTime).TotalMinutes / 5))
    $proven = [System.Collections.Generic.List[object]]::new()
    $unknown = [System.Collections.Generic.List[object]]::new()
    $assumed = 0
    # The first bin Graph can still answer for (Get-CAInvQuietRun keeps the same day of margin).
    $edge = [int][Math]::Ceiling(($Now.AddDays(1 - $GraphDays) - $Start).TotalMinutes / 5)
    if ($origin -lt $tail) {
        # Bins that a reported stop explains, with the margins of Get-CAInvImpactGap. A message without a duration
        # explains nothing.
        $skip = [System.Collections.Generic.HashSet[int]]::new()
        foreach ($stop in @($Explained | Where-Object { $_ -and $_.To -gt $_.From })) {
            $stopFrom = [Math]::Max($origin, [int][Math]::Floor(($stop.From - $Start.UtcDateTime).TotalMinutes / 5) - 6)
            $stopTo = [Math]::Min($tail, [int][Math]::Ceiling(($stop.To - $Start.UtcDateTime).TotalMinutes / 5) + 36)
            for ($bin = $stopFrom; $bin -lt $stopTo; $bin++) { [void]$skip.Add($bin) }
        }
        # A run is cut at the edge, so an export that stopped long ago is still held against the days Graph does keep.
        $runs = [System.Collections.Generic.List[object]]::new()
        $run = $null
        for ($bin = $origin; $bin -lt $tail; $bin++) {
            if ([long]$bins[$bin] -ne 0 -or $skip.Contains($bin)) { $run = $null; continue }
            if ($run -and $bin -ne $edge) { $run.To = $bin + 1; continue }
            $run = [pscustomobject]@{ From = $bin; To = $bin + 1 }
            $runs.Add($run)
        }
        $rule = @{ Bins = $bins; BinCount = $tail; ActiveHours = @{}; FirstBin = $origin }
        $asked = @(foreach ($gap in @(Get-CAInvGapFromRun -Run $runs.ToArray() @rule)) {
                foreach ($part in $gap.Parts) { [pscustomobject]@{ From = $part.From; To = $part.To; Expected = $gap.Average * ($part.To - $part.From) } }
            })
        $recent = @($asked | Where-Object From -GE $edge)
        $confirmed = [System.Collections.Generic.List[int]]::new()
        $quiet = @(if ($recent.Count -gt 0) { Get-CAInvQuietRun -Run $recent -Start $Start -Now $Now -GraphDays $GraphDays -Confirmed $confirmed })
        $assumed = [Math]::Max(0, $quiet.Count - 40)

        # A period with a sign-in in Graph is a gap, whatever its size. Periods with at most two busy bins between them are one.
        $period = $null
        foreach ($part in @($asked | Where-Object { $_.From -in $confirmed } | Sort-Object -Property From)) {
            $partFrom = $Start.UtcDateTime.AddMinutes(5 * $part.From)
            $partTo = $Start.UtcDateTime.AddMinutes(5 * $part.To)
            if ($period -and $partFrom -le $period.To.AddMinutes(10)) { $period.To = $partTo; continue }
            $period = [pscustomobject]@{ From = $partFrom; To = $partTo }
            $proven.Add($period)
        }
        # What nobody could answer has to meet the rule on its own: a few quiet minutes are no finding.
        $left = @($asked | Where-Object { $_.From -ge $edge -and $_.From -notin $confirmed -and $_.From -notin $quiet })
        if ($left.Count -gt 0) {
            foreach ($gap in @(Get-CAInvGapFromRun -Run $left @rule)) {
                $unknown.Add([pscustomobject]@{
                        From = $Start.UtcDateTime.AddMinutes(5 * ($gap.Parts | Measure-Object -Property From -Minimum).Minimum)
                        To   = $Start.UtcDateTime.AddMinutes(5 * ($gap.Parts | Measure-Object -Property To -Maximum).Maximum)
                    })
            }
        }
    }
    $judgedFrom = $Start.UtcDateTime.AddMinutes(5 * $origin)
    Write-CAInvTrace "log silence judged-from=$($judgedFrom.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)) proven=$($proven.Count) unknown=$($unknown.Count) assumed=$assumed"
    [pscustomobject]@{
        JudgedFrom = $judgedFrom
        AssessedFrom = $Start.UtcDateTime.AddMinutes(5 * [Math]::Max($origin, $edge))
        Proven     = [object[]]@($proven)
        Unknown    = [object[]]@($unknown)
        Assumed    = $assumed
    }
}
