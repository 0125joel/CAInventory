function Read-CAInvMethodGap {
    <#
    .SYNOPSIS
    The periods of the last -Days days in which Log Analytics misses sign-ins, judged on the non-interactive table.
    .DESCRIPTION
    Returns Now, Start (UTC) and Gaps, an array of From and To (UTC, To exclusive). The gap that runs to the end
    has To = Now. One query counts, per five-minute bin, the non-interactive sign-ins of the workspace (and the
    earliest interactive sign-in, for the start of its data). The gaps are found with Get-CAInvImpactGap, the same
    rule the Policy impact page uses for its own periods.

    The non-interactive table is the signal for both tables: it is almost never silent, while interactive sign-ins
    stop on a quiet weekend. A daily cap on ingestion stops both. The last two hours are not judged, because
    ingestion runs behind. Before the first non-interactive record of the workspace there is no signal, so nothing
    there is judged (a shorter retention of that table, for example). When that record shows that the export started
    then, the time up to 24 hours after it is a gap (Get-CAInvExportStart). With no non-interactive record at all nothing
    shows that the export ran, so the whole window is one gap.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 90)] [int] $Days,
        # The end of the window; a parameter so a test can pin it.
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow,
        # Days the workspace keeps, and days Graph keeps (to tell a quiet stretch from a gap). 0: not known, not asked.
        [int] $Retention = 0,
        [ValidateRange(0, 30)] [int] $GraphDays = 0
    )
    Write-CAInvTrace 'helper Read-CAInvMethodGap'
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    # Whole seconds, as in Read-CAInvImpactLogAnalytics, so the bins and the gap edges line up with that read.
    $end = [datetimeoffset]::FromUnixTimeSeconds($Now.ToUnixTimeSeconds())
    # On a whole five minutes of the clock: counted from the moment of the run, the same sign-ins gave a gap one time
    # and a quiet stretch the next (measured).
    $start = [datetimeoffset]::FromUnixTimeSeconds([long][Math]::Floor($end.AddDays(-$Days).ToUnixTimeSeconds() / 300) * 300)
    $startUtc = $start.UtcDateTime
    $endUtc = $end.UtcDateTime
    $from = $start.ToString($format, $culture)
    # Two days before the window as well, so the records just before it do not make the first bin look missing.
    $query = @"
union
  (AADNonInteractiveUserSignInLogs
    | where TimeGenerated >= datetime($from) - 2d
    | where CreatedDateTime >= datetime($from) - 2d
    | summarize Rows = count() by Bin = bin_at(CreatedDateTime, 5m, datetime($from))
    | extend Source = "NonInteractive"),
  (SigninLogs
    | where TimeGenerated >= datetime($from) - 2d
    | where CreatedDateTime >= datetime($from) - 2d
    | summarize Rows = count(), Bin = min(CreatedDateTime)
    | extend Source = "Interactive")
"@
    $rows = @(Read-CAInvLogAnalytics -Query $query)

    $bins = @{}
    $nonInteractiveRows = 0
    $dataStart = $null
    foreach ($row in $rows) {
        $source = [string](Get-CAInvProperty $row 'Source' '')
        $count = 0L
        $countValid = [long]::TryParse([string](Get-CAInvProperty $row 'Rows' ''), [ref]$count) -and $count -ge 0
        # The interactive part is one row: with no interactive sign-in it has no bin, and that is not an error.
        if ($source -eq 'Interactive' -and $countValid -and $count -eq 0) { continue }
        $bin = ConvertTo-CAInvUtcDate (Get-CAInvProperty $row 'Bin')
        if ($null -eq $bin -or -not $countValid -or $source -notin @('NonInteractive', 'Interactive')) {
            throw 'Log Analytics returned a sign-in row for the method gap without a valid source, bin or count.'
        }
        if ($null -eq $dataStart -or $bin -lt $dataStart) { $dataStart = $bin }
        if ($source -eq 'Interactive') { continue }
        $nonInteractiveRows++
        $index = [int][Math]::Floor(($bin - $startUtc).TotalMinutes / 5)
        $bins[$index] = $count + [long]$bins[$index]
    }

    $gaps = [System.Collections.Generic.List[object]]::new()
    if ($nonInteractiveRows -eq 0) {
        # Nothing shows that the export ran at all: the whole window is one gap.
        $gaps.Add([pscustomobject]@{ From = $startUtc; To = $endUtc })
    }
    else {
        $first = [int](($bins.Keys | Measure-Object -Minimum).Minimum)
        # Bins before the window (the two days read for the first record) are judged too, when the table holds them.
        $origin = [Math]::Max(0, $first)
        $tailBin = $Days * 288 - 24
        $tailUtc = $startUtc.AddMinutes(5 * $tailBin)
        if ($tailBin - $origin -ge 1) {
            $shifted = @{}
            foreach ($index in $bins.Keys) { $shifted[$index - $origin] = $bins[$index] }
            $firstBin = if ($first -lt 0) { [Math]::Max(-576, $first - $origin) } else { 0 }
            $found = @(Get-CAInvImpactGap -Bins $shifted -BinCount ($tailBin - $origin) -FirstBin $firstBin -Start $start.AddMinutes(5 * $origin) -Now $end -GraphDays $GraphDays)
            foreach ($gap in $found) {
                $gapFrom = $startUtc.AddMinutes(5 * ($gap.From + $origin))
                $gapTo = $startUtc.AddMinutes(5 * ($gap.To + $origin))
                # A gap that reaches the tail may still be going on: it runs to now.
                if ($gapTo -ge $tailUtc) { $gapTo = $endUtc }
                $gaps.Add([pscustomobject]@{ From = $gapFrom; To = $gapTo })
            }
        }
        # An export that started in or just before the window: the time before it and its first day are a gap.
        $completeFrom = Get-CAInvExportStart -FirstRecord $dataStart -WindowStart $startUtc -Days $Days -Retention $Retention
        if ($null -ne $completeFrom -and $completeFrom -gt $startUtc) {
            $gaps.Add([pscustomobject]@{ From = $startUtc; To = $(if ($completeFrom -ge $tailUtc) { $endUtc } else { $completeFrom }) })
        }
    }

    # Sorted, and gaps that overlap or touch are one.
    $merged = [System.Collections.Generic.List[object]]::new()
    foreach ($gap in @($gaps | Sort-Object -Property From)) {
        $last = if ($merged.Count -gt 0) { $merged[$merged.Count - 1] } else { $null }
        if ($null -ne $last -and $gap.From -le $last.To) {
            if ($gap.To -gt $last.To) { $last.To = $gap.To }
        }
        else { $merged.Add([pscustomobject]@{ From = $gap.From; To = $gap.To }) }
    }
    [pscustomobject]@{ Now = $endUtc; Start = $startUtc; Gaps = [object[]]@($merged) }
}

function Read-CAInvMethodUsageFromGraph {
    <#
    .SYNOPSIS
    The authentication methods used in the interactive sign-ins of the given periods, counted from Graph.
    .DESCRIPTION
    Returns a hashtable: method name to the number of steps, counted the way the Log Analytics usage query counts
    them. -Range items have From and To (UTC); a To of $null, or a To at -Now, is open-ended. Each period is cut into
    one-day pieces, and all pieces are read in one call. A step is one authenticationDetails entry with succeeded
    true and a method; the same correlation id, step time and method counts once.
    Only the interactive log is read here: the non-interactive log has no sign-in that Graph can add to the methods
    (only Password and Previously satisfied, which Log Analytics also reports).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object[]] $Range,
        [ValidateRange(1, 90)] [int] $Days = 30,
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow
    )
    Write-CAInvTrace 'helper Read-CAInvMethodUsageFromGraph'
    $end = [datetimeoffset]::FromUnixTimeSeconds($Now.ToUnixTimeSeconds())
    $pieces = [System.Collections.Generic.List[object]]::new()
    foreach ($item in @($Range)) {
        if ($null -eq $item) { continue }
        $cursor = [datetimeoffset]$item.From
        $to = if ($null -eq $item.To) { $end } else { [datetimeoffset]$item.To }
        while ($cursor -lt $to) {
            # One day at most per piece, as the sign-in reader splits its slices.
            $next = if (($to - $cursor).TotalHours -gt 24) { $cursor.AddDays(1) } else { $to }
            $pieces.Add([pscustomobject]@{ From = $cursor; To = $(if ($next -ge $end) { $null } else { $next }) })
            $cursor = $next
        }
    }
    $counts = @{}
    if ($pieces.Count -eq 0) { return $counts }

    Assert-CAInvSignInTenant
    $read = Read-CAInvSignInSlice -Kind InteractiveMethod -Days $Days -Range $pieces -Now $end

    # One step counts once across the sign-ins of the pieces: a token exchange can repeat it in several records.
    $steps = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($row in @($read.Rows)) {
        if ([string]$row.userType -ne 'member') { continue }
        foreach ($detail in @($row.authenticationDetails)) {
            if ($null -eq $detail) { continue }
            $method = [string]$detail.authenticationMethod
            if ([string]$detail.succeeded -ne 'true' -or -not $method) { continue }
            $key = [string]$row.correlationId + [char]0x1F + [string]$detail.authenticationStepDateTime + [char]0x1F + $method
            if (-not $steps.Add($key)) { continue }
            $counts[$method] = 1 + [int]$counts[$method]
        }
    }
    $counts
}

function Format-CAInvMethodGapNote {
    <#
    .SYNOPSIS
    The sentences that tell a reader where Log Analytics missed sign-ins, and what was read from Graph instead.
    .DESCRIPTION
    -Coverage is the coverage of Read-CAInvMethodMatrix or Read-CAInvMethodUsage (a missing key counts as none).
    Returns an empty string when there is nothing to say, otherwise sentences that start with a space. At most five
    periods are named, then the number of the rest.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Coverage)
    if ($null -eq $Coverage) { return '' }
    $gapError = [string](Get-CAInvProperty $Coverage 'GapError' '')
    if ($gapError) { return " Whether Log Analytics misses sign-ins could not be checked ($gapError)." }
    $culture = [cultureinfo]::InvariantCulture
    $filled = @(Get-CAInvProperty $Coverage 'Filled' @())
    $missing = @(Get-CAInvProperty $Coverage 'Missing' @())
    $fillError = [string](Get-CAInvProperty $Coverage 'FillError' '')
    function Format-Periods {
        param([object[]] $Periods)
        $named = @($Periods | Select-Object -First 5 | ForEach-Object {
                $_.From.ToString('yyyy-MM-dd HH:mm', $culture) + ' to ' + $_.To.ToString('yyyy-MM-dd HH:mm', $culture) + ' UTC'
            })
        $text = $named -join '; '
        if ($Periods.Count -gt 5) { $text += "; and $($Periods.Count - 5) more" }
        $text
    }
    $text = ''
    if ($filled.Count -gt 0) {
        $word = if ($filled.Count -eq 1) { 'period' } else { 'periods' }
        $text += " Log Analytics missed sign-ins in $($filled.Count) $word ($(Format-Periods $filled)). The interactive sign-ins of those periods were read from Graph, so the non-interactive ones may be missing from the counts."
    }
    if ($missing.Count -gt 0) {
        $word = if ($missing.Count -eq 1) { 'period' } else { 'periods' }
        $errorText = if ($fillError) { " [$fillError]" } else { '' }
        $text += " Log Analytics misses sign-ins in $($missing.Count) $word that could not be read from Graph ($(Format-Periods $missing))$errorText, so the counts can be too low."
    }
    $text
}
