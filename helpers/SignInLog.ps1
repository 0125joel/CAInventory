function Read-CAInvSignIn {
    <#
    .SYNOPSIS
    Returns the interactive user sign-ins of the last CAInventory.LookbackDays days.
    .DESCRIPTION
    Five checks read the same sign-in log, and paging through it takes minutes in a busy tenant, so the rows are
    read once and reused for the same tenant and window for up to 30 minutes. The objects are shared between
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
    $tenantId = [string](Get-MgContext -ErrorAction SilentlyContinue).TenantId
    if ($script:CAInvSignInCache -isnot [hashtable] -or $script:CAInvSignInCache.ContainsKey('Rows')) { $script:CAInvSignInCache = @{} }
    $cached = $script:CAInvSignInCache[$Kind]
    if ($cached -and $cached.TenantId -eq $tenantId -and $cached.Days -eq $Days -and ([datetime]::UtcNow - $cached.ReadAt) -lt [timespan]::FromMinutes(30)) {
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
    $script:CAInvSignInCache[$Kind] = @{ TenantId = $tenantId; Days = $Days; ReadAt = [datetime]::UtcNow; Rows = $read.Rows }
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

    Returns Rows (unique by id, newest slice first) and Stats (see Get-CAInvSignInReadStats).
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
    # The fields the five checks, LegacyTraffic.ps1 and the Policy impact page use; the full sign-in is large.
    # Not tokenProtectionStatusDetails: Graph answered 400 BadRequest with it in \$select (measured), so a Graph
    # row has no token protection code and a token protection failure from Graph stays a block.
    $select = 'id,createdDateTime,appId,appDisplayName,clientAppUsed,conditionalAccessStatus,appliedConditionalAccessPolicies,status,userId,userPrincipalName,signInEventTypes,deviceDetail,location,resourceDisplayName'
    # Without the Prefer header Graph returns reportOnly* and newer policy results as unknownFutureValue.
    $headers = @{ Prefer = 'include-unknown-enum-members' }
    # Lets the other slices stop at their next page once one slice has failed for good.
    $abort = [hashtable]::Synchronized(@{ Failed = $false })
    # Shared by the slices so equal values are stored once. Every sign-in lists every policy of the tenant with
    # all its details, so a raw Graph row weighs tens of KB in a tenant with many policies, and a busy tenant's
    # window ran a session into tens of GB (measured). Rows are cut to the fields the checks and the Policy impact
    # page read, and a row's policy results, its strings and its nested objects are shared with every row that
    # has the same values. The cached rows are read-only (see Read-CAInvSignIn), so sharing is safe.
    $intern = [System.Collections.Concurrent.ConcurrentDictionary[string, object]]::new([System.StringComparer]::Ordinal)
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
            ImportGraph   = $false
            GraphVersion  = $null
            Abort         = $abort
            Intern        = $intern
        }
    })

    # One script block for both paths, so the code a test runs in this runspace is the code the parallel runspaces
    # run. It reads everything from its input object: a parallel runspace sees no pack helper and no caller variable.
    $reader = {
        $slice = $_
        $result = [pscustomobject]@{
            Index = $slice.Index; From = $slice.From; To = $slice.To; Rows = @(); Pages = 0; Throttled = 0
            Retries = 0; Earliest = $null; Seconds = 0; Error = $null; Aborted = $false
        }
        $sliceWatch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            # A new runspace would otherwise autoload the newest installed version, not the one holding the
            # connection; the Graph context lives in that module's assembly and is shared by the whole process.
            if ($slice.ImportGraph) { Import-Module -Name Microsoft.Graph.Authentication -RequiredVersion $slice.GraphVersion -ErrorAction Stop }
            $rows = [System.Collections.Generic.List[object]]::new()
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
                $intern = $slice.Intern
                foreach ($source in @($page.value)) {
                    if ($null -eq $source) { continue }
                    # Inline, not a helper: a parallel runspace sees no pack function. Each key starts with its
                    # kind, so a string, a policy list and a nested object never share a key, and null is kept
                    # apart from empty. A value is built only when the key is new.
                    $row = [pscustomobject]@{
                        id                               = $source.id
                        createdDateTime                  = $source.createdDateTime
                        appId                            = $source.appId
                        appDisplayName                   = $source.appDisplayName
                        resourceDisplayName              = $source.resourceDisplayName
                        clientAppUsed                    = $source.clientAppUsed
                        conditionalAccessStatus          = $source.conditionalAccessStatus
                        userId                           = $source.userId
                        userPrincipalName                = $source.userPrincipalName
                        signInEventTypes                 = $null
                        status                           = $null
                        deviceDetail                     = $null
                        location                         = $null
                        appliedConditionalAccessPolicies = $null
                    }
                    foreach ($property in $row.PSObject.Properties) {
                        $text = $property.Value
                        if ($text -is [string] -and $property.Name -ne 'id') { $property.Value = $intern.GetOrAdd('s:' + $text, $text) }
                    }
                    $shared = $null
                    $value = $source.signInEventTypes
                    if ($null -ne $value) {
                        $key = 't:' + ($value -join "`t")
                        if (-not $intern.TryGetValue($key, [ref]$shared)) { $shared = $intern.GetOrAdd($key, [string[]]@($value)) }
                        $row.signInEventTypes = $shared
                    }
                    $value = $source.status
                    if ($null -ne $value) {
                        $code = $value.errorCode
                        $reason = $value.failureReason
                        $key = 'u:' + $(if ($null -eq $code) { "`0" } else { $code.GetType().Name + ':' + $code }) + "`t" + $(if ($null -eq $reason) { "`0" } else { $reason })
                        if (-not $intern.TryGetValue($key, [ref]$shared)) { $shared = $intern.GetOrAdd($key, [pscustomobject]@{ errorCode = $code; failureReason = $reason }) }
                        $row.status = $shared
                    }
                    $value = $source.deviceDetail
                    if ($null -ne $value) {
                        $os = $value.operatingSystem
                        $compliant = $value.isCompliant
                        $trust = $value.trustType
                        $key = 'd:' + $(if ($null -eq $os) { "`0" } else { $os }) + "`t" + $(if ($null -eq $compliant) { "`0" } else { [string]$compliant }) + "`t" + $(if ($null -eq $trust) { "`0" } else { $trust })
                        if (-not $intern.TryGetValue($key, [ref]$shared)) { $shared = $intern.GetOrAdd($key, [pscustomobject]@{ operatingSystem = $os; isCompliant = $compliant; trustType = $trust }) }
                        $row.deviceDetail = $shared
                    }
                    $value = $source.location
                    if ($null -ne $value) {
                        $country = $value.countryOrRegion
                        $key = 'l:' + $(if ($null -eq $country) { "`0" } else { $country })
                        if (-not $intern.TryGetValue($key, [ref]$shared)) { $shared = $intern.GetOrAdd($key, [pscustomobject]@{ countryOrRegion = $country }) }
                        $row.location = $shared
                    }
                    # Only id, result and the enforced controls of an entry are read (Evidence-01, Evidence-02,
                    # Get-CAInvPolicyImpact, Get-CAInvImpactReason). Rows with the same results share one list.
                    $value = $source.appliedConditionalAccessPolicies
                    if ($null -ne $value) {
                        $builder = [System.Text.StringBuilder]::new('p:')
                        foreach ($entry in $value) {
                            if ($null -eq $entry) { [void]$builder.Append("`0`n"); continue }
                            $grant = $entry.enforcedGrantControls
                            $session = $entry.enforcedSessionControls
                            [void]$builder.Append($entry.id).Append("`t").Append($entry.result).Append("`t").
                                Append($(if ($null -eq $grant) { "`0" } else { $grant -join "`v" })).Append("`t").
                                Append($(if ($null -eq $session) { "`0" } else { $session -join "`v" })).Append("`n")
                        }
                        $key = $builder.ToString()
                        if (-not $intern.TryGetValue($key, [ref]$shared)) {
                            # A list seen for the first time still shares each entry: one policy result differs
                            # between users far more often than the whole list.
                            $lines = $key.Substring(2).Split("`n")
                            $index = 0
                            $list = [object[]]@(foreach ($entry in $value) {
                                    $line = $lines[$index++]
                                    if ($null -eq $entry) { $null; continue }
                                    $item = $null
                                    if (-not $intern.TryGetValue('e:' + $line, [ref]$item)) {
                                        $item = $intern.GetOrAdd('e:' + $line, [pscustomobject]@{
                                                id                      = $entry.id
                                                result                  = $entry.result
                                                enforcedGrantControls   = $entry.enforcedGrantControls
                                                enforcedSessionControls = $entry.enforcedSessionControls
                                            })
                                    }
                                    $item
                                })
                            $shared = $intern.GetOrAdd($key, $list)
                        }
                        $row.appliedConditionalAccessPolicies = $shared
                    }
                    $rows.Add($row)
                    $raw = $row.createdDateTime
                    $parsed = [datetimeoffset]::MinValue
                    $when = if ($raw -is [datetimeoffset]) { $raw.ToUniversalTime() }
                    elseif ($raw -is [datetime]) { [datetimeoffset]::new($raw.ToUniversalTime()) }
                    elseif ($null -ne $raw -and [datetimeoffset]::TryParse([string]$raw, [cultureinfo]::InvariantCulture,
                            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $parsed.ToUniversalTime() }
                    else { $null }
                    if ($null -ne $when -and ($null -eq $earliest -or $when -lt $earliest)) { $earliest = $when }
                }
                $next = if ($null -ne $page.PSObject.Properties['@odata.nextLink']) { [string]$page.'@odata.nextLink' } else { $null }
            }
            $result.Rows = $rows.ToArray()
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
    $results = @(if ($mode -eq 'Parallel') {
        $items | ForEach-Object -Parallel $reader -ThrottleLimit $ThrottleLimit
    }
    else {
        $items | ForEach-Object -Process $reader
    })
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
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $duplicates = 0
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($result in $results) {
        foreach ($row in $result.Rows) {
            $id = [string]$row.id
            if ($id -and -not $seen.Add($id)) { $duplicates++; continue }
            $rows.Add($row)
        }
    }
    $earliest = @($results | Where-Object { $null -ne $_.Earliest } | ForEach-Object { $_.Earliest } | Sort-Object | Select-Object -First 1)
    $stats = [pscustomobject]@{
        EventType     = $EventType
        Days          = $Days
        From          = $start
        To            = $end
        Earliest      = $(if ($earliest.Count -gt 0) { $earliest[0] } else { $null })
        Rows          = $rows.Count
        Pages         = [int](($results | Measure-Object -Property Pages -Sum).Sum)
        Slices        = $results.Count
        Seconds       = [Math]::Round($watch.Elapsed.TotalSeconds, 1)
        Throttled     = [int](($results | Measure-Object -Property Throttled -Sum).Sum)
        Retries       = [int](($results | Measure-Object -Property Retries -Sum).Sum)
        Duplicates    = $duplicates
        Mode          = $mode
        ThrottleLimit = $(if ($mode -eq 'Parallel') { $ThrottleLimit } else { 1 })
        ReadAt        = [datetime]::UtcNow
        Succeeded     = $true
        Error         = $null
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Stats = $stats }
}
