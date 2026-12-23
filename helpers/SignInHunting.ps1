# The non-interactive sign-ins of periods the workspace misses, from Microsoft Defender advanced hunting.

function Test-CAInvHuntingScope {
    <#
    .SYNOPSIS
    True when the Graph connection has the permission to run hunting queries. It is optional: without it Graph reads the sign-in log.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $context = try { Get-MgContext -ErrorAction Stop } catch { $null }
    @(@($context.Scopes) | Where-Object { $_ -in 'ThreatHunting.Read.All', 'ThreatHunting.ReadWrite.All' }).Count -gt 0
}

function New-CAInvHuntingSignInQuery {
    <#
    .SYNOPSIS
    The KQL that condenses the non-interactive sign-ins in EntraIdSignInEvents, with {from} and {to} still to fill in.
    .DESCRIPTION
    The counterpart of New-CAInvImpactSignInQuery: the same groups and policy entries, and a total from the same data.
    Defender holds some sign-ins twice, so each RequestId (the sign-in id of Graph) counts once. The query travels in
    the address of a GET request, which refuses a line break and a backslash (measured: 400), so tab and line feed come from
    make_string and the text is one line. Seen is the newest sign-in of a group, and the oldest of all in the total. EntraIdSignInEvents has no failure reason text and no token protection code.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $NotApplied)
    (@'
let b = materialize(EntraIdSignInEvents | where Timestamp >= datetime({from}) and Timestamp < datetime({to}) | where LogonType has "nonInteractiveUser"
| summarize arg_max(ReportId, *) by RequestId | extend CA = todynamic(ConditionalAccessPolicies) | extend Had = coalesce(array_length(CA), 0) > 0);
let p = b | where Had | mv-apply e = CA to typeof(dynamic) on (where tostring(e.result) !in ({not})
| summarize E = make_list(strcat(tostring(e.id), make_string(9), tostring(e.result), make_string(9), tostring(e.enforcedGrantControls), make_string(9), tostring(e.enforcedSessionControls))));
union p, (b | where not(Had) | extend E = dynamic([])) | extend P = strcat_array(array_sort_asc(E), make_string(10))
| summarize N = count(), Seen = max(Timestamp) by AccountObjectId, AccountUpn, Application, ResourceDisplayName, ClientAppUsed, OSPlatform, IsCompliant, DeviceTrustType, Country, ErrorCode, Had, P
| extend Kind = "group" | union (b | summarize N = count(), Seen = min(Timestamp) | extend Kind = "total")
'@ -replace '\r?\n', ' ').Replace('{not}', ($NotApplied -replace ',\s+', ','))
}

function Measure-CAInvHuntingSignIn {
    <#
    .SYNOPSIS
    Counts the non-interactive sign-ins Defender holds in [-From, -To). Throws when Defender cannot be asked.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param([Parameter(Mandatory)] [datetimeoffset] $From, [Parameter(Mandatory)] [datetimeoffset] $To)
    Write-CAInvTrace 'helper Measure-CAInvHuntingSignIn'
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $query = 'EntraIdSignInEvents | where Timestamp >= datetime({0}) and Timestamp < datetime({1}) | where LogonType has "nonInteractiveUser" | summarize by RequestId | summarize N = count()' -f
        $From.UtcDateTime.ToString($format, $culture), $To.UtcDateTime.ToString($format, $culture)
    $text = Invoke-MgGraphRequest -Method GET -Uri ("beta/security/getRunHuntingQuery(query='" + [uri]::EscapeDataString($query) + "')") -OutputType Json -ErrorAction Stop
    $rows = @(($text | ConvertFrom-Json).results)
    $count = 0L
    if ($rows.Count -ne 1 -or -not [long]::TryParse([string]$rows[0].N, [ref]$count)) { throw 'Defender gave no count.' }
    $count
}

function Start-CAInvHuntingRead {
    <#
    .SYNOPSIS
    Starts reading periods from Defender, one query at a time, and returns the read for Complete-CAInvHuntingRead.
    .DESCRIPTION
    Each -Period has Gap (its number), From, To and Expected (sign-ins). One query at a time on purpose: all hunting in a
    tenant shares one CPU quota, and when it is used up hunting is blocked for everyone until the next cycle (Learn,
    advanced hunting quotas). For the same reason a 429 is not asked again: it ends the read, and Graph takes over.
    A query stops after three minutes (Learn), so a period is cut into pieces of at most 150,000 expected sign-ins, and
    a piece that is still too large is halved, down to an hour.
    With -GraphVersion the read runs as a job, in a runspace that imports that version of the Graph module. Without it
    the read runs when it is completed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object[]] $Period,
        [Parameter(Mandatory)] [string] $NotApplied,
        [string] $GraphVersion,
        [ValidateRange(1, 1000000)] [int] $PieceSize = 150000
    )
    Write-CAInvTrace "helper Start-CAInvHuntingRead periods=$($Period.Count) background=$([bool]$GraphVersion)"
    $pieces = foreach ($item in $Period) {
        $minutes = [int](([datetimeoffset]$item.To) - ([datetimeoffset]$item.From)).TotalMinutes
        $count = [Math]::Max(1, [Math]::Min([int][Math]::Ceiling([double]$item.Expected / $PieceSize), [int][Math]::Floor($minutes / 60)))
        for ($i = 0; $i -lt $count; $i++) {
            [pscustomobject]@{
                Gap = $item.Gap; From = ([datetimeoffset]$item.From).AddMinutes([Math]::Floor($minutes * $i / $count))
                To = ([datetimeoffset]$item.From).AddMinutes([Math]::Floor($minutes * ($i + 1) / $count))
            }
        }
    }
    $work = [pscustomobject]@{ Pieces = @($pieces); Template = New-CAInvHuntingSignInQuery -NotApplied $NotApplied; GraphVersion = $GraphVersion; Delay = 10 }
    # Reads everything from its input object: a parallel runspace sees no pack helper and no caller variable.
    $reader = {
        $work = $_
        if ($work.GraphVersion) { Import-Module -Name Microsoft.Graph.Authentication -RequiredVersion $work.GraphVersion -ErrorAction Stop }
        $format = 'yyyy-MM-ddTHH:mm:ssZ'
        $culture = [cultureinfo]::InvariantCulture
        $stack = [System.Collections.Generic.Stack[object]]::new()
        for ($i = $work.Pieces.Count - 1; $i -ge 0; $i--) { $stack.Push($work.Pieces[$i]) }
        $lost = @{}
        $refused = $null
        while ($stack.Count -gt 0) {
            $piece = $stack.Pop()
            # A period that misses one piece is read from Graph as a whole, so its other pieces are not worth a query.
            if ($lost.ContainsKey($piece.Gap)) { continue }
            $answer = [pscustomobject]@{ Gap = $piece.Gap; From = $piece.From; To = $piece.To; Rows = $null; Error = $refused; Seconds = 0.0 }
            if ($refused) { $lost[$piece.Gap] = $true; $answer; continue }
            $query = $work.Template.Replace('{from}', $piece.From.UtcDateTime.ToString($format, $culture)).Replace('{to}', $piece.To.UtcDateTime.ToString($format, $culture))
            $halved = $false
            for ($attempt = 0; $attempt -lt 2; $attempt++) {
                $watch = [System.Diagnostics.Stopwatch]::StartNew()
                try {
                    $text = Invoke-MgGraphRequest -Method GET -Uri ("beta/security/getRunHuntingQuery(query='" + [uri]::EscapeDataString($query) + "')") -OutputType Json -ErrorAction Stop
                    $answer.Rows = @(($text | ConvertFrom-Json).results)
                    $answer.Error = $null
                    $answer.Seconds = $watch.Elapsed.TotalSeconds
                    break
                }
                catch {
                    $answer.Seconds = $watch.Elapsed.TotalSeconds
                    $status = 0
                    try { $status = [int]$_.Exception.Response.StatusCode } catch { $status = 0 }
                    $message = [string]$_.Exception.Message + ' ' + [string]$_.ErrorDetails.Message
                    if ($status -eq 0 -and $message -match '\b(401|403|429|500|502|503|504)\b') { $status = [int]$Matches[1] }
                    $answer.Error = if ($status) { "HTTP $status" } else { [string]$_.Exception.Message }
                    if ($status -in 401, 403, 429) { $refused = $answer.Error; break }
                    $tooLarge = $status -in 408, 504 -or $message -match 'time ?out|timed out|TaskCanceled|exceeded|excessive|too large'
                    $minutes = [int]($piece.To - $piece.From).TotalMinutes
                    if ($tooLarge -and $minutes -ge 120) {
                        $middle = $piece.From.AddMinutes([Math]::Floor($minutes / 2))
                        $stack.Push([pscustomobject]@{ Gap = $piece.Gap; From = $middle; To = $piece.To })
                        $stack.Push([pscustomobject]@{ Gap = $piece.Gap; From = $piece.From; To = $middle })
                        $halved = $true
                        break
                    }
                    if ($status -notin 500, 502, 503) { break }
                    if ($attempt -eq 0) { Start-Sleep -Seconds $work.Delay }
                }
            }
            if ($halved) { continue }
            if ($answer.Error) { $lost[$piece.Gap] = $true }
            $answer
        }
    }
    $pending = [pscustomobject]@{ Work = $work; Reader = $reader; Period = $Period; Job = $null }
    if ($GraphVersion) { $pending.Job = $work | ForEach-Object -Parallel $reader -ThrottleLimit 1 -AsJob }
    $pending
}

function Stop-CAInvHuntingRead {
    <#
    .SYNOPSIS
    Stops a read of Start-CAInvHuntingRead whose result is no longer needed. Nothing happens when it is done.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Pending)
    if ($null -eq $Pending -or $null -eq $Pending.Job) { return }
    Write-CAInvTrace 'helper Stop-CAInvHuntingRead'
    Remove-Job -Job $Pending.Job -Force -ErrorAction Ignore
}

function Complete-CAInvHuntingRead {
    <#
    .SYNOPSIS
    Waits for a read of Start-CAInvHuntingRead and returns, per period, its groups or the reason it cannot be used.
    .DESCRIPTION
    Returns one object per period: Gap, Groups (Row, Count and LastSeen, for ConvertFrom-CAInvImpactSignInGroup),
    SignIns, Earliest, and Failure. A period is only usable when its answers cover it from start to end and each answer holds as many
    sign-ins as the total computed from the same data; a truncated answer misses that total.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Pending)
    Write-CAInvTrace 'helper Complete-CAInvHuntingRead'
    $fault = $null
    $answers = try {
        if ($Pending.Job) { @(Receive-Job -Job $Pending.Job -Wait -AutoRemoveJob -ErrorAction Stop) }
        else { @($Pending.Work | ForEach-Object -Process $Pending.Reader) }
    }
    catch { $fault = $_.Exception.Message; @() }
    foreach ($item in $Pending.Period) {
        $out = [pscustomobject]@{ Gap = $item.Gap; Groups = [System.Collections.Generic.List[object]]::new(); SignIns = 0L; Earliest = $null; Failure = $fault }
        $next = [datetimeoffset]$item.From
        foreach ($answer in @($answers | Where-Object { $_.Gap -eq $item.Gap } | Sort-Object -Property { $_.From.UtcTicks })) {
            Write-CAInvTrace "hunting query gap=$($answer.Gap) rows=$(@($answer.Rows).Count) seconds=$([Math]::Round($answer.Seconds, 1))$(if ($answer.Error) { " error=$($answer.Error)" })"
            if ($out.Failure) { continue }
            if ($answer.Error) { $out.Failure = $answer.Error; continue }
            if ($answer.From -ne $next) { $out.Failure = 'an answer is missing'; continue }
            $next = $answer.To
            $total = $null
            $sum = 0L
            foreach ($row in $answer.Rows) {
                $count = 0L
                if (-not [long]::TryParse([string]$row.N, [ref]$count)) { $out.Failure = 'an answer has a row without a count'; break }
                if ($row.Kind -eq 'total') {
                    $total = $count
                    if ($count -gt 0 -and $null -eq $out.Earliest) { $out.Earliest = ConvertTo-CAInvUtcDate $row.Seen }
                    continue
                }
                $sum += $count
                $out.Groups.Add(@{
                        Count = $count; LastSeen = ConvertTo-CAInvUtcDate $row.Seen
                        Row   = [pscustomobject]@{
                            UserId = [string]$row.AccountObjectId; UserPrincipalName = [string]$row.AccountUpn; AppDisplayName = [string]$row.Application
                            ResourceDisplayName = [string]$row.ResourceDisplayName; ClientAppUsed = [string]$row.ClientAppUsed; DeviceOS = [string]$row.OSPlatform
                            DeviceCompliant = $(switch ([string]$row.IsCompliant) { '1' { 'true' } '0' { 'false' } default { '' } })
                            DeviceTrust = [string]$row.DeviceTrustType; Country = [string]$row.Country; FailureReason = ''; ErrorCode = [string]$row.ErrorCode
                            TokenCode = $null; Had = $row.Had; Policies = [string]$row.P
                        }
                    })
            }
            if (-not $out.Failure -and ($null -eq $total -or $total -ne $sum)) { $out.Failure = "an answer holds $sum of $total sign-ins" }
            $out.SignIns += $sum
        }
        if (-not $out.Failure -and $next -ne [datetimeoffset]$item.To) { $out.Failure = 'an answer is missing' }
        if ($out.Failure) { $out.Groups.Clear(); $out.SignIns = 0L }
        $out
    }
}
