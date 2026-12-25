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

function Get-CAInvHuntingError {
    <#
    .SYNOPSIS
    A failed hunting request as a short text: 'HTTP 403', or the start of the message when it has no status.
    .DESCRIPTION
    The Graph module repeats a 429 or 504 itself, up to three times, and then throws without a response: the message holds the
    name of the status (TooManyRequests) and no number (measured). -Name maps those names.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord, [Parameter(Mandatory)] [hashtable] $Name)
    $status = 0
    try { $status = [int]$ErrorRecord.Exception.Response.StatusCode } catch { $status = 0 }
    $message = [string]$ErrorRecord.Exception.Message
    if ($status -eq 0) { foreach ($key in $Name.Keys) { if ($message -match "\b($key|$($Name[$key]))\b") { $status = $Name[$key]; break } } }
    if ($status) { return "HTTP $status" }
    $message = $message -replace '\s+', ' '
    $message.Substring(0, [Math]::Min(120, $message.Length))
}

function Get-CAInvHuntingStatusName {
    # The names of the HTTP status in the messages of the Graph module.
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    @{ TooManyRequests = 429; Forbidden = 403; Unauthorized = 401; GatewayTimeout = 504; ServiceUnavailable = 503; BadGateway = 502; InternalServerError = 500; BadRequest = 400 }
}

function New-CAInvHuntingSignInQuery {
    <#
    .SYNOPSIS
    The KQL that condenses the non-interactive sign-ins in EntraIdSignInEvents, with {from}, {to}, {first} and {step} to fill in.
    .DESCRIPTION
    The counterpart of New-CAInvImpactSignInQuery: the same groups and policy entries, and a total from the same data.
    Leaves out the ten minutes that start every {step} seconds from {first} on: Graph reads those, as a check.
    Defender holds some sign-ins twice, so each RequestId (the sign-in id of Graph) counts once. The query travels in
    the address of a GET request, which refuses a line break, a backslash and a / in it (measured: 400), so tab and line feed come from
    make_string and the text is one line, without spaces it does not need. Seen is the newest sign-in of a group, and the oldest
    of all in the total. EntraIdSignInEvents has no failure reason text and no token protection code.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $NotApplied)
    (@'
let b = materialize(EntraIdSignInEvents | where Timestamp >= datetime({from}) and Timestamp < datetime({to}) | where LogonType has "nonInteractiveUser"
| extend M = datetime_diff("second", Timestamp, datetime({first})) | where M < 0 or M % {step} >= 600
| summarize arg_max(ReportId, *) by RequestId | extend CA = todynamic(ConditionalAccessPolicies) | extend Had = coalesce(array_length(CA), 0) > 0);
let p = b | where Had | mv-apply e = CA to typeof(dynamic) on (where tostring(e.result) !in ({not})
| summarize E = make_list(strcat(tostring(e.id), make_string(9), tostring(e.result), make_string(9), tostring(e.enforcedGrantControls), make_string(9), tostring(e.enforcedSessionControls))));
union p, (b | where not(Had) | extend E = dynamic([])) | extend P = strcat_array(array_sort_asc(E), make_string(10))
| summarize N = count(), Seen = max(Timestamp) by AccountObjectId, AccountUpn, Application, ResourceDisplayName, ClientAppUsed, OSPlatform, IsCompliant, DeviceTrustType, Country, ErrorCode, Had, P
| extend Kind = "group" | union (b | summarize N = count(), Seen = min(Timestamp) | extend Kind = "total")
'@ -replace '\r?\n', ' ' -replace '\s*\|\s*', '|' -replace ' (=|>=|<) ', '$1' -replace ',\s+', ',').Replace('{not}', ($NotApplied -replace ',\s+', ','))
}

function Measure-CAInvHuntingSignIn {
    <#
    .SYNOPSIS
    Counts the non-interactive sign-ins Defender holds in each check of a period. Throws a short text when it cannot be asked.
    .DESCRIPTION
    The checks are the ten minutes that start every -Step seconds from -First on, before -To. Returns a hashtable: the
    number of the check (0 is the first) and its sign-ins; a check without sign-ins has no key. The query gives the second
    at which a check starts, not its number: Graph refuses a query with a / in this address (measured: 400).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [datetimeoffset] $First, [Parameter(Mandatory)] [datetimeoffset] $To, [Parameter(Mandatory)] [int] $Step)
    Write-CAInvTrace 'helper Measure-CAInvHuntingSignIn'
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $query = ('EntraIdSignInEvents|where Timestamp>=datetime({first}) and Timestamp<datetime({to})|where LogonType has "nonInteractiveUser"|extend M=datetime_diff("second",Timestamp,datetime({first}))' +
        '|where M % {step}<600|summarize by RequestId,K=bin(M,{step})|summarize N=count() by K').
        Replace('{first}', $First.UtcDateTime.ToString($format, $culture)).Replace('{to}', $To.UtcDateTime.ToString($format, $culture)).Replace('{step}', [string]$Step)
    $text = try { Invoke-MgGraphRequest -Method GET -Uri ("beta/security/getRunHuntingQuery(query='" + [uri]::EscapeDataString($query) + "')") -OutputType Json -ErrorAction Stop }
    catch {
        $said = [regex]::Match([string]$_.ErrorDetails.Message, '"message"\s*:\s*"((?:[^"\\]|\\.)*)"').Groups[1].Value
        $failure = Get-CAInvHuntingError -ErrorRecord $_ -Name (Get-CAInvHuntingStatusName)
        Write-CAInvTrace "hunting count refused=$failure $($said.Substring(0, [Math]::Min(200, $said.Length)))"
        throw $failure
    }
    $answer = $text | ConvertFrom-Json
    if ($null -eq $answer -or $null -eq $answer.PSObject.Properties['results']) { throw 'Defender gave no count' }
    $counts = @{}
    foreach ($row in @($answer.results)) {
        $check = 0; $count = 0L
        if (-not [int]::TryParse([string]$row.K, [ref]$check) -or -not [long]::TryParse([string]$row.N, [ref]$count)) { throw 'Defender gave no count' }
        $counts[[int]($check / $Step)] = $count
    }
    $counts
}

function Start-CAInvHuntingRead {
    <#
    .SYNOPSIS
    Starts reading periods from Defender, one query at a time, and returns the read for Complete-CAInvHuntingRead.
    .DESCRIPTION
    Each -Period comes from Get-CAInvHuntingPeriod. One query at a time on purpose: all hunting in a tenant shares one CPU
    quota, and when it is used up hunting is blocked for everyone until the next cycle (Learn, advanced hunting quotas). For
    the same reason a refusal (429, 401 or 403) ends the read, and Graph takes over; only the Graph module itself repeats a 429.
    A 400, 500, 502 or 503 gets one second try after ten seconds, unless its text says that the piece is too large: a busy
    tenant gave a 400 that passed by itself (measured).
    A query stops after three minutes (Learn), so a period is cut into pieces of at most 150,000 expected sign-ins. When a
    piece is still too large, or its answer was cut off, it and every later piece of that length are halved, down to an
    hour. The third time that happens ends the read, so a slow Defender cannot hold up the page.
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
                To = ([datetimeoffset]$item.From).AddMinutes([Math]::Floor($minutes * ($i + 1) / $count)); First = $item.First; Step = $item.Step
            }
        }
    }
    $work = [pscustomobject]@{ Pieces = @($pieces); Template = New-CAInvHuntingSignInQuery -NotApplied $NotApplied; GraphVersion = $GraphVersion; Delay = 10; Status = Get-CAInvHuntingStatusName }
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
        $strikes = 0
        $longest = [int]::MaxValue
        while ($stack.Count -gt 0) {
            $piece = $stack.Pop()
            # A period that misses one piece is read from Graph as a whole, so its other pieces are not worth a query.
            if ($lost.ContainsKey($piece.Gap)) { continue }
            $answer = [pscustomobject]@{ Gap = $piece.Gap; From = $piece.From; To = $piece.To; Rows = $null; Error = $refused; Seconds = 0.0; Said = '' }
            if ($refused) { $lost[$piece.Gap] = $true; $answer; continue }
            $minutes = [int]($piece.To - $piece.From).TotalMinutes
            $halve = $minutes -gt $longest -and $minutes -ge 120
            if (-not $halve) {
                $query = $work.Template.Replace('{from}', $piece.From.UtcDateTime.ToString($format, $culture)).Replace('{to}', $piece.To.UtcDateTime.ToString($format, $culture)).
                    Replace('{first}', $piece.First.UtcDateTime.ToString($format, $culture)).Replace('{step}', [string]$piece.Step)
                $tooLarge = $false
                for ($attempt = 0; $attempt -lt 2; $attempt++) {
                    $watch = [System.Diagnostics.Stopwatch]::StartNew()
                    try {
                        $text = Invoke-MgGraphRequest -Method GET -Uri ("beta/security/getRunHuntingQuery(query='" + [uri]::EscapeDataString($query) + "')") -OutputType Json -ErrorAction Stop
                        $rows = @(($text | ConvertFrom-Json).results)
                        $answer.Seconds = $watch.Elapsed.TotalSeconds
                        # The groups must add up to the total of the same data; an answer that was cut off does not.
                        $total = $null
                        $sum = 0L
                        foreach ($row in $rows) { if ($row.Kind -eq 'total') { $total = [long]$row.N } else { $sum += [long]$row.N } }
                        if ($null -ne $total -and $total -eq $sum) { $answer.Rows = $rows; $answer.Error = $null }
                        else { $answer.Error = "an answer holds $sum of $total sign-ins"; $tooLarge = $true }
                        break
                    }
                    catch {
                        $answer.Seconds = $watch.Elapsed.TotalSeconds
                        $failure = $_
                        # The same as Get-CAInvHuntingError, which a parallel runspace cannot call.
                        $status = 0
                        try { $status = [int]$failure.Exception.Response.StatusCode } catch { $status = 0 }
                        $message = [string]$failure.Exception.Message
                        if ($status -eq 0) { foreach ($key in $work.Status.Keys) { if ($message -match "\b($key|$($work.Status[$key]))\b") { $status = $work.Status[$key]; break } } }
                        $message = $message -replace '\s+', ' '
                        $answer.Error = if ($status) { "HTTP $status" } else { $message.Substring(0, [Math]::Min(120, $message.Length)) }
                        # What Defender said last, for the trace, also when the second try succeeds. A piece that is halved gives no line.
                        $said = [regex]::Match([string]$failure.ErrorDetails.Message, '"message"\s*:\s*"((?:[^"\\]|\\.)*)"').Groups[1].Value
                        $answer.Said = "$($answer.Error) $($said.Substring(0, [Math]::Min(200, $said.Length)))".Trim()
                        # First the refusals: their text can also speak of a limit that was exceeded.
                        if ($answer.Error -in 'HTTP 401', 'HTTP 403', 'HTTP 429') { $refused = $answer.Error; break }
                        $tooLarge = $answer.Error -eq 'HTTP 504' -or ([string]$failure.Exception.Message + ' ' + [string]$failure.ErrorDetails.Message) -match 'time ?out|timed out|TaskCanceled|exceeded|excessive|too large'
                        # A 400 can pass by itself (measured), so it gets a second try too.
                        if ($tooLarge -or $answer.Error -notin 'HTTP 400', 'HTTP 500', 'HTTP 502', 'HTTP 503') { break }
                        if ($attempt -eq 0) { Start-Sleep -Seconds $work.Delay }
                    }
                }
                if ($tooLarge) {
                    $strikes++
                    if ($strikes -ge 3) { $refused = $answer.Error }
                    elseif ($minutes -ge 120) { $halve = $true; $longest = [Math]::Min($longest, [int][Math]::Ceiling($minutes / 2)) }
                }
            }
            if ($halve) {
                $middle = $piece.From.AddMinutes([Math]::Floor($minutes / 2))
                $stack.Push([pscustomobject]@{ Gap = $piece.Gap; From = $middle; To = $piece.To; First = $piece.First; Step = $piece.Step })
                $stack.Push([pscustomobject]@{ Gap = $piece.Gap; From = $piece.From; To = $middle; First = $piece.First; Step = $piece.Step })
                continue
            }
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
    sign-ins as the total computed from the same data; a truncated answer misses that total. The device trust types were seen in the
    words of Graph; Learn lists shorter ones for the same column, so both are understood.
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
            Write-CAInvTrace "hunting query gap=$($answer.Gap) rows=$(@($answer.Rows).Count) seconds=$([Math]::Round($answer.Seconds, 1))$(if ($answer.Error) { " error=$($answer.Error)" })$(if ($answer.Said) { " refused=$($answer.Said)" })"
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
                            DeviceTrust = $(switch ([string]$row.DeviceTrustType) { 'ServerAd' { 'Hybrid Azure AD joined' } 'AzureAd' { 'Azure AD joined' } 'Workplace' { 'Azure AD registered' } default { [string]$row.DeviceTrustType } })
                            Country = [string]$row.Country; FailureReason = ''; ErrorCode = [string]$row.ErrorCode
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
