function Read-CAInvSignIn {
    <#
    .SYNOPSIS
    Returns the interactive user sign-ins of the last CAInventory.LookbackDays days.
    .DESCRIPTION
    Five checks read the same sign-in log, and paging through it takes minutes in a busy tenant, so the rows are
    read once and reused for the same run, tenant and window. The objects are shared between
    checks and must be treated as read-only.
    #>
    [CmdletBinding()]
    param()
    $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($days -lt 1 -or $days -gt 90) {
        throw 'CAInventory.LookbackDays must be between 1 and 90.'
    }
    Read-CAInvSignInLog -Kind Interactive -Days $days
}

function Read-CAInvNonInteractiveSignIn {
    <#
    .SYNOPSIS
    Returns the non-interactive user sign-ins of the last -Days days (1 to 30), for the Policy impact page.
    .DESCRIPTION
    Non-interactive sign-ins are often ten to a hundred times as many as interactive ones, so the caller passes a
    shorter window (CAInventory.ImpactLookbackDays). Cached like Read-CAInvSignIn, under its own key.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [int] $Days)
    if ($Days -lt 1 -or $Days -gt 30) {
        throw 'CAInventory.ImpactLookbackDays must be between 1 and 30.'
    }
    Read-CAInvSignInLog -Kind NonInteractive -Days $Days
}

function Get-CAInvSignInReadStats {
    <#
    .SYNOPSIS
    Returns the statistics of the last read of the interactive or non-interactive sign-in log, or $null.
    .DESCRIPTION
    Rows, Pages, Slices, Seconds (wall clock), Throttled (429 responses), Retries, Earliest (oldest createdDateTime
    seen, so the window the log actually holds), From and To (the window asked for, To is the read time because the
    newest slice is open-ended), Days, EventType, Mode (Parallel or Sequential), ThrottleLimit, Duplicates (rows on a
    slice boundary that came back twice), ReadAt, Succeeded and Error. A cache hit keeps the stats of the read that
    filled the cache.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidateSet('Interactive', 'NonInteractive')] [string] $Kind)
    if (-not $script:CAInvSignInReadStats) { return $null }
    $script:CAInvSignInReadStats[$Kind]
}

function Measure-CAInvSignIn {
    <#
    .SYNOPSIS
    The number of sign-ins behind -Rows. One row can stand for many identical sign-ins (CAInvSignInCount).
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Rows)
    $total = 0
    foreach ($row in $Rows) {
        if ($null -eq $row) { continue }
        $count = $row.PSObject.Properties['CAInvSignInCount']
        $total += if ($count) { [int]$count.Value } else { 1 }
    }
    $total
}

function Get-CAInvSignInDefinition {
    <#
    .SYNOPSIS
    What one kind of sign-in is: its event type and the fields read for it. A new kind or field is added here.
    .DESCRIPTION
    Select is what the checks, LegacyTraffic.ps1 and the Policy impact page use; the full sign-in is large. The
    reader keeps only these fields of each row, and of the nested objects only the parts listed in Nested and in
    PolicyFields, so a field a new use case needs has to be added here or it is dropped.
    Not tokenProtectionStatusDetails in Select: Graph answered 400 BadRequest with it (measured), so a Graph row
    has no token protection code and a token protection failure from Graph stays a block.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [ValidateSet('interactiveUser', 'nonInteractiveUser')] [string] $EventType)
    @{
        EventType    = $EventType
        Select       = 'id,createdDateTime,appId,appDisplayName,clientAppUsed,conditionalAccessStatus,appliedConditionalAccessPolicies,status,userId,userPrincipalName,signInEventTypes,deviceDetail,location,resourceDisplayName'
        Nested       = @{
            status                       = @('errorCode', 'failureReason')
            deviceDetail                 = @('operatingSystem', 'isCompliant', 'trustType')
            location                     = @('countryOrRegion')
            tokenProtectionStatusDetails = @('signInSessionStatusCode')
        }
        PolicyFields = @('id', 'displayName', 'result', 'enforcedGrantControls', 'enforcedSessionControls')
    }
}

function Read-CAInvSignInLog {
    <#
    .SYNOPSIS
    Cache, tenant check and statistics around Read-CAInvSignInSlice for one kind of sign-in.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('Interactive', 'NonInteractive')] [string] $Kind,
        [Parameter(Mandatory)] [ValidateRange(1, 90)] [int] $Days,
        # Runs every slice in this runspace; the parallel runspaces cannot see test stubs or pack helpers.
        [switch] $Sequential
    )
    # Kept for the whole run and tenant: the checks and the report are far apart, and reading again costs minutes.
    $cache = Get-CAInvRunStore -Name SignIn
    $cached = $cache[$Kind]
    if ($cached -and $cached.Days -eq $Days) {
        return $cached.Rows
    }
    # The parallel runspaces cannot call pack helpers, so the tenant is checked here, once, the way
    # Read-CAInvGraph checks it for every other read.
    $expectedTenant = [string](Get-CAInvTarget).TenantId
    if ($expectedTenant) {
        $context = Get-MgContext -ErrorAction Stop
        if (-not $context -or $context.TenantId -ne $expectedTenant) {
            throw 'The connected Graph tenant does not match CAInventory.TenantId.'
        }
    }
    # A replaced window is let go before the new one is read, so both are never held at once.
    $cache.Remove($Kind)
    $cached = $null
    if (-not $script:CAInvSignInReadStats) { $script:CAInvSignInReadStats = @{} }
    $eventType = if ($Kind -eq 'Interactive') { 'interactiveUser' } else { 'nonInteractiveUser' }
    try {
        $read = Read-CAInvSignInSlice -EventType $eventType -Days $Days -Sequential:$Sequential
    }
    catch {
        $script:CAInvSignInReadStats[$Kind] = [pscustomobject]@{
            Kind = $Kind; EventType = $eventType; Days = $Days; ReadAt = [datetime]::UtcNow; Succeeded = $false; Error = $_.Exception.Message
        }
        throw
    }
    $read.Stats | Add-Member -NotePropertyName Kind -NotePropertyValue $Kind -Force
    $script:CAInvSignInReadStats[$Kind] = $read.Stats
    # Stored only after every slice was read, so an error never leaves a half-filled cache behind.
    $cache[$Kind] = @{ Days = $Days; Rows = $read.Rows }
    $read.Rows
}

function Read-CAInvSignInSlice {
    <#
    .SYNOPSIS
    Reads one kind of user sign-in from the beta sign-in log in one-day slices, up to five at a time.
    .DESCRIPTION
    A page of the sign-in log takes 18 to 35 seconds however few rows it holds (measured), so the wait is in API
    latency, not in data. Slices of one day are read in parallel to overlap that latency. The reporting API allows
    5 requests per 10 seconds per app and tenant (Learn, throttling-limits, identity and access reports). Each slice
    has at most one request in flight and a page takes far longer than 10 seconds, so five slices stay at or under
    that budget; a 429 that still comes (another app reading the same tenant) is honoured, not fought. A page that
    gets 429, 500, 502, 503 or 504 is retried up to five times, after Retry-After or 5 seconds; a page that times out
    (300 s in the Graph SDK) is asked again up to twice. A slice that still fails stops
    the read with an error; no partial result is returned.

    Each page is condensed as it arrives, so memory follows the number of different sign-ins and not the number of
    sign-ins: a busy tenant repeats the same token refresh all day, and keeping each one used more than 30 GB
    (measured). Sign-ins of one slice (one day) that are equal in every kept field become one row, with
    CAInvSignInCount, the newest createdDateTime, CAInvFirstSeen and, for interactive ones, CAInvTimes (the UTC
    ticks of every sign-in, 8 bytes each, so a shorter window or an hour can still be counted exactly). Only the fields of
    Get-CAInvSignInDefinition are kept, and equal values are stored once and shared. Rows are read-only.

    Returns Rows (condensed, newest slice first) and Stats (see Get-CAInvSignInReadStats).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('interactiveUser', 'nonInteractiveUser')] [string] $EventType,
        [Parameter(Mandatory)] [ValidateRange(1, 90)] [int] $Days,
        # Five matches the reporting API budget of 5 requests per 10 seconds; more would only buy 429s.
        [ValidateRange(1, 5)] [int] $ThrottleLimit = 5,
        [switch] $Sequential,
        # The end of the window; a parameter so a test can pin it.
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow
    )
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    # Whole seconds, so every boundary written into a filter is exactly the boundary of the next slice.
    $end = [datetimeoffset]::FromUnixTimeSeconds($Now.ToUnixTimeSeconds())
    $start = $end.AddDays(-$Days)
    $definition = Get-CAInvSignInDefinition -EventType $EventType
    $select = $definition.Select
    # Shared by every slice: one copy of each distinct value, and a serial number per copy to compare rows by.
    $shared = [System.Collections.Concurrent.ConcurrentDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $serials = [System.Collections.Concurrent.ConcurrentDictionary[object, string]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    # Without the Prefer header Graph returns reportOnly* and newer policy results as unknownFutureValue.
    $headers = @{ Prefer = 'include-unknown-enum-members' }
    # Lets the other slices stop at their next page once one slice has failed for good.
    $abort = [hashtable]::Synchronized(@{ Failed = $false })
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $items = @(for ($index = 0; $index -lt $Days; $index++) {
        $to = $end.AddDays(-$index)
        $from = $end.AddDays(-($index + 1))
        # Learn documents ge and le for createdDateTime, so neighbouring slices share their boundary second and a
        # row exactly on it comes back twice; the merge below removes it by id. The newest slice has no upper bound,
        # so a sign-in logged during the read or a clock that runs behind Graph does not fall outside every slice.
        # The event type is always explicit: beta returns only interactive sign-ins without it, which would hide
        # what is read. Never filter on appliedConditionalAccessPolicies here: Graph then returns 0 rows without
        # an error (measured).
        $filter = 'createdDateTime ge ' + $from.ToString($format, $culture)
        if ($index -gt 0) { $filter += ' and createdDateTime le ' + $to.ToString($format, $culture) }
        $filter += " and signInEventTypes/any(t: t eq '" + $EventType + "')"
        [pscustomobject]@{
            Index         = $index
            From          = $from
            To            = $(if ($index -gt 0) { $to } else { $null })
            Uri           = 'https://graph.microsoft.com/beta/auditLogs/signIns?$filter=' + [uri]::EscapeDataString($filter) + '&$select=' + [uri]::EscapeDataString($select)
            Headers       = $headers
            MaxRetries    = 5
            # A timeout already cost 300 s, so it gets fewer tries than a quick 429 or 503.
            MaxTimeoutRetries = 2
            FallbackDelay = 5
            MaxDelay      = 120
            Interactive   = $EventType -eq 'interactiveUser'
            ImportGraph   = $false
            GraphVersion  = $null
            Abort         = $abort
            Fields        = [string[]]($definition.Select -split ',') + @('tokenProtectionStatusDetails')
            Nested        = $definition.Nested
            PolicyFields  = [string[]]$definition.PolicyFields
            Shared        = $shared
            Serials       = $serials
        }
    })

    # One script block for both paths, so the code a test runs in this runspace is the code the parallel runspaces
    # run. It reads everything from its input object: a parallel runspace sees no pack helper and no caller variable.
    $reader = {
        $slice = $_
        $result = [pscustomobject]@{
            Index = $slice.Index; From = $slice.From; To = $slice.To; Rows = @(); Pages = 0; Throttled = 0
            Retries = 0; Earliest = $null; Seconds = 0; Error = $null; Aborted = $false; SignIns = 0; Duplicates = 0
        }
        $unit = [string][char]0x1F
        # The one shared copy of an object with only -Names of -Source. Properties the source does not have stay absent.
        function Get-SharedObject {
            param($Source, [string[]] $Names)
            if ($null -eq $Source) { return $null }
            $values = [ordered]@{}
            $key = [System.Text.StringBuilder]::new('o')
            foreach ($name in $Names) {
                $property = $Source.PSObject.Properties[$name]
                if ($null -eq $property) { continue }
                $value = $property.Value
                $values[$name] = $value
                $null = $key.Append($unit).Append($name).Append('=')
                if ($null -eq $value) { $null = $key.Append([char]0) }
                elseif ($value -is [array]) { $null = $key.Append('[').Append([string]::Join($unit, [object[]]$value)).Append(']') }
                else { $null = $key.Append($value.GetType().Name).Append(':').Append([string]$value) }
            }
            $slice.Shared.GetOrAdd($key.ToString(), [pscustomobject]$values)
        }
        function Get-CompactRow {
            param($Row)
            $compact = [ordered]@{}
            foreach ($name in $slice.Fields) {
                $property = $Row.PSObject.Properties[$name]
                if ($null -eq $property) { continue }
                $value = $property.Value
                if ($null -eq $value) { $compact[$name] = $null }
                elseif ($name -eq 'appliedConditionalAccessPolicies') {
                    # The hot path: every sign-in lists every policy, so no function call or lookup per entry. One
                    # key for the whole list; the entry objects are only looked up for a list not seen before.
                    $key = [System.Text.StringBuilder]::new('l')
                    foreach ($entry in $value) {
                        $null = $key.Append($unit).Append($entry.id).Append($unit).Append($entry.result).Append($unit).Append($entry.displayName)
                        foreach ($control in $entry.enforcedGrantControls) { $null = $key.Append($unit).Append('g').Append($control) }
                        foreach ($control in $entry.enforcedSessionControls) { $null = $key.Append($unit).Append('s').Append($control) }
                    }
                    $text = $key.ToString()
                    $known = $null
                    if (-not $slice.Shared.TryGetValue($text, [ref]$known)) {
                        $known = $slice.Shared.GetOrAdd($text, [object[]]@(foreach ($entry in $value) { Get-SharedObject -Source $entry -Names $slice.PolicyFields }))
                    }
                    $compact[$name] = $known
                }
                elseif ($slice.Nested.ContainsKey($name)) { $compact[$name] = Get-SharedObject -Source $value -Names $slice.Nested[$name] }
                elseif ($name -eq 'signInEventTypes') { $compact[$name] = $slice.Shared.GetOrAdd('t' + $unit + [string]::Join($unit, [object[]]@($value)), [object[]]@($value)) }
                elseif ($value -is [string] -and $name -notin @('id', 'createdDateTime')) { $compact[$name] = $slice.Shared.GetOrAdd('s' + $unit + $value, $value) }
                else { $compact[$name] = $value }
            }
            # A dictionary, not yet an object: listing the properties of an object costs several KB per row.
            $compact
        }
        $sliceWatch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            # A new runspace would otherwise autoload the newest installed version, not the one holding the
            # connection; the Graph context lives in that module's assembly and is shared by the whole process.
            if ($slice.ImportGraph) { Import-Module -Name Microsoft.Graph.Authentication -RequiredVersion $slice.GraphVersion -ErrorAction Stop }
            # One row per distinct sign-in of this slice, in the order first seen (Graph returns newest first).
            $groups = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $order = [System.Collections.Generic.List[object]]::new()
            $earliest = $null
            $next = $slice.Uri
            while ($next) {
                if ($slice.Abort['Failed']) { $result.Aborted = $true; throw 'Stopped because another slice of the sign-in log failed.' }
                $attempt = 0
                $timeouts = 0
                $page = $null
                while ($true) {
                    try {
                        $page = Invoke-MgGraphRequest -Method GET -Uri $next -Headers $slice.Headers -OutputType PSObject -ErrorAction Stop
                        break
                    }
                    catch {
                        $failure = $_
                        $response = $failure.Exception.Response
                        $status = 0
                        if ($null -ne $response) { try { $status = [int]$response.StatusCode } catch { $status = 0 } }
                        if ($status -eq 0) {
                            $message = [string]$failure.Exception.Message
                            if ($message -match '\b429\b|TooManyRequests') { $status = 429 }
                            elseif ($message -match '\b503\b|ServiceUnavailable') { $status = 503 }
                            elseif ($message -match '\b502\b|BadGateway') { $status = 502 }
                            elseif ($message -match '\b504\b|GatewayTimeout') { $status = 504 }
                            # The Graph SDK gives up on a page after 300 s (HttpClient.Timeout) and throws a
                            # cancellation without a response. A busy tenant's non-interactive log hits that on
                            # a slow page (measured); asking for the same page again usually returns it.
                            elseif ($message -match 'HttpClient\.Timeout|timed out|TaskCanceled') { $status = 408 }
                        }
                        # 500 and 502 included: the reporting API returns them now and then for a page that
                        # works when asked again, and one such page would otherwise fail the whole read.
                        if ($status -notin @(408, 429, 500, 502, 503, 504)) { throw $failure }
                        # Timeouts have their own, smaller budget, so earlier 429s do not use it up.
                        if ($status -eq 408) { if ($timeouts -ge $slice.MaxTimeoutRetries) { throw $failure }; $timeouts++ }
                        elseif ($attempt -ge $slice.MaxRetries) { throw $failure }
                        else { $attempt++ }
                        $result.Retries++
                        if ($status -eq 429) { $result.Throttled++ }
                        $delay = $slice.FallbackDelay
                        $retryAfter = $null
                        if ($null -ne $response) { try { $retryAfter = $response.Headers.RetryAfter } catch { $retryAfter = $null } }
                        if ($null -ne $retryAfter) {
                            if ($null -ne $retryAfter.Delta) { $delay = [int][Math]::Ceiling($retryAfter.Delta.TotalSeconds) }
                            elseif ($null -ne $retryAfter.Date) { $delay = [int][Math]::Ceiling(($retryAfter.Date - [datetimeoffset]::UtcNow).TotalSeconds) }
                        }
                        Start-Sleep -Seconds ([Math]::Min([Math]::Max($delay, 1), $slice.MaxDelay))
                    }
                }
                $result.Pages++
                if ($null -eq $page -or $null -eq $page.PSObject.Properties['value']) { throw 'A page of the sign-in log had no value array.' }
                foreach ($row in @($page.value)) {
                    $raw = $row.createdDateTime
                    $parsed = [datetimeoffset]::MinValue
                    $when = if ($raw -is [datetimeoffset]) { $raw.ToUniversalTime() }
                    elseif ($raw -is [datetime]) { [datetimeoffset]::new($raw.ToUniversalTime()) }
                    elseif ($null -ne $raw -and [datetimeoffset]::TryParse([string]$raw, [cultureinfo]::InvariantCulture,
                            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $parsed.ToUniversalTime() }
                    else { $null }
                    # A sign-in on the boundary second also comes back in the next newer slice, which keeps it.
                    if ($null -ne $slice.To -and $null -ne $when -and $when -eq $slice.To) { $result.Duplicates++; continue }
                    $id = [string]$row.id
                    if ($id -and -not $seen.Add($id)) { $result.Duplicates++; continue }
                    $result.SignIns++
                    if ($null -ne $when -and ($null -eq $earliest -or $when -lt $earliest)) { $earliest = $when }

                    $compact = Get-CompactRow -Row $row
                    $key = [System.Text.StringBuilder]::new()
                    foreach ($name in $compact.Keys) {
                        if ($name -in @('id', 'createdDateTime')) { continue }
                        $value = $compact[$name]
                        $null = $key.Append($unit).Append($name).Append('=')
                        if ($null -eq $value) { $null = $key.Append([char]0) }
                        elseif ($value -is [string] -or $value -is [ValueType]) { $null = $key.Append([string]$value) }
                        else {
                            $serial = $null
                            if (-not $slice.Serials.TryGetValue($value, [ref]$serial)) { $serial = $slice.Serials.GetOrAdd($value, [guid]::NewGuid().ToString('N')) }
                            $null = $key.Append($serial)
                        }
                    }
                    $text = $key.ToString()
                    $group = $null
                    if (-not $groups.TryGetValue($text, [ref]$group)) {
                        $group = @{ Row = $compact; Count = 0; First = $when; FirstRaw = $raw; Last = $when; LastRaw = $raw; Times = [System.Collections.Generic.List[long]]::new() }
                        $groups[$text] = $group
                        $order.Add($group)
                    }
                    $group.Count++
                    if ($null -ne $when) {
                        if ($null -eq $group.First -or $when -lt $group.First) { $group.First = $when; $group.FirstRaw = $raw }
                        if ($null -eq $group.Last -or $when -gt $group.Last) { $group.Last = $when; $group.LastRaw = $raw }
                        if ($slice.Interactive) { $group.Times.Add($when.UtcTicks) }
                    }
                }
                $next = if ($null -ne $page.PSObject.Properties['@odata.nextLink']) { [string]$page.'@odata.nextLink' } else { $null }
            }
            $result.Rows = @(foreach ($group in $order) {
                $row = $group.Row
                if ($row.Contains('createdDateTime')) { $row['createdDateTime'] = $group.LastRaw }
                $row['CAInvSignInCount'] = [int]$group.Count
                $row['CAInvFirstSeen'] = $group.FirstRaw
                if ($slice.Interactive) { $row['CAInvTimes'] = $group.Times.ToArray() }
                [pscustomobject]$row
            })
            $result.Earliest = $earliest
        }
        catch {
            $result.Error = $_.Exception.Message
            $slice.Abort['Failed'] = $true
        }
        $result.Seconds = [Math]::Round($sliceWatch.Elapsed.TotalSeconds, 1)
        $result
    }

    $mode = 'Sequential'
    if (-not $Sequential -and $ThrottleLimit -gt 1 -and $items.Count -gt 1) {
        $graph = Get-Module -Name Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1
        if ($graph) {
            # A version that cannot be imported by name (loaded from a path outside PSModulePath) cannot be loaded
            # in a new runspace either, so that session reads sequentially. Checked once per version.
            if (-not $script:CAInvGraphModuleImportable) { $script:CAInvGraphModuleImportable = @{} }
            $version = [string]$graph.Version
            if (-not $script:CAInvGraphModuleImportable.ContainsKey($version)) {
                $script:CAInvGraphModuleImportable[$version] = @(Get-Module -ListAvailable -Name Microsoft.Graph.Authentication | Where-Object { [string]$_.Version -eq $version }).Count -gt 0
            }
            if ($script:CAInvGraphModuleImportable[$version]) {
                $mode = 'Parallel'
                foreach ($item in $items) { $item.ImportGraph = $true; $item.GraphVersion = $version }
            }
        }
    }
    # Slices come out as they finish, so the count shows the read is moving.
    $progress = @{ Slices = 0; Rows = 0 }
    $show = {
        $progress.Slices++
        $progress.Rows += $_.SignIns
        Write-Progress -Id 7301 -Activity "Reading $EventType sign-ins" -Status "$($progress.Slices) of $($items.Count) days, $($progress.Rows) sign-ins" -PercentComplete ([int](100 * $progress.Slices / $items.Count))
        $_
    }
    $results = @(if ($mode -eq 'Parallel') {
        $items | ForEach-Object -Parallel $reader -ThrottleLimit $ThrottleLimit | ForEach-Object -Process $show
    }
    else {
        $items | ForEach-Object -Process $reader | ForEach-Object -Process $show
    })
    Write-Progress -Id 7301 -Activity "Reading $EventType sign-ins" -Completed
    $results = @($results | Sort-Object Index)
    $failed = @($results | Where-Object { $_.Error -and -not $_.Aborted } | Select-Object -First 1)
    if ($failed.Count -eq 0) { $failed = @($results | Where-Object { $_.Error } | Select-Object -First 1) }
    if ($failed.Count -gt 0 -or $results.Count -ne $items.Count) {
        $what = if ($failed.Count -gt 0) {
            $range = $failed[0].From.ToString($format, $culture) + ' to ' + $(if ($failed[0].To) { $failed[0].To.ToString($format, $culture) } else { 'now' })
            "the slice $range failed: $($failed[0].Error)"
        }
        else { "only $($results.Count) of $($items.Count) slices returned" }
        throw "The $EventType sign-in log could not be read completely; $what"
    }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($result in $results) { foreach ($row in $result.Rows) { $rows.Add($row) } }
    $earliest = @($results | Where-Object { $null -ne $_.Earliest } | ForEach-Object { $_.Earliest } | Sort-Object | Select-Object -First 1)
    $stats = [pscustomobject]@{
        EventType     = $EventType
        Days          = $Days
        From          = $start
        To            = $end
        Earliest      = $(if ($earliest.Count -gt 0) { $earliest[0] } else { $null })
        Rows          = [int](($results | Measure-Object -Property SignIns -Sum).Sum)
        GroupedRows   = $rows.Count
        Pages         = [int](($results | Measure-Object -Property Pages -Sum).Sum)
        Slices        = $results.Count
        Seconds       = [Math]::Round($watch.Elapsed.TotalSeconds, 1)
        Throttled     = [int](($results | Measure-Object -Property Throttled -Sum).Sum)
        Retries       = [int](($results | Measure-Object -Property Retries -Sum).Sum)
        Duplicates    = [int](($results | Measure-Object -Property Duplicates -Sum).Sum)
        Mode          = $mode
        ThrottleLimit = $(if ($mode -eq 'Parallel') { $ThrottleLimit } else { 1 })
        ReadAt        = [datetime]::UtcNow
        Succeeded     = $true
        Error         = $null
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Stats = $stats }
}
