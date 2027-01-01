function Read-CAInvSignIn {
    <#
    .SYNOPSIS
    Returns the interactive user sign-ins of the last CAInventory.LookbackDays days, 30 at most.
    .DESCRIPTION
    Five checks read the same sign-in log, and paging through it takes minutes in a busy tenant, so the rows are
    read once and reused for the same run, tenant and window. The objects are shared between
    checks and must be treated as read-only. Graph keeps sign-ins for 30 days at most (Learn, data retention), so no
    older day is asked for: it holds nothing and can still fail the read.
    #>
    [CmdletBinding()]
    param(
        # The same read, started earlier with Start-CAInvSignInRead: wait for it instead of reading.
        [AllowNull()] [object] $Started
    )
    Write-CAInvTrace 'helper Read-CAInvSignIn'
    $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($days -lt 1 -or $days -gt 90) {
        throw 'CAInventory.LookbackDays must be between 1 and 90.'
    }
    Read-CAInvSignInLog -Kind Interactive -Days ([Math]::Min($days, 30)) -Started $Started
}

function Start-CAInvSignInRead {
    <#
    .SYNOPSIS
    Starts the read of Read-CAInvSignIn for the last 30 days as a job, so the older days can be read meanwhile.
    .DESCRIPTION
    Returns $null when those days were read before in this run, or in a session that cannot read in parallel. The caller
    completes the read (Read-CAInvSignIn -Started) or stops it (Stop-CAInvSignInSlice).
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Start-CAInvSignInRead'
    $cached = (Get-CAInvRunStore -Name SignIn)['Interactive']
    if ($cached -and $cached.Days -eq 30) { return $null }
    Assert-CAInvSignInTenant
    $pending = Read-CAInvSignInSlice -Kind Interactive -Days 30 -Background
    if ($pending.Job) { $pending } else { $null }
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
    Write-CAInvTrace 'helper Read-CAInvNonInteractiveSignIn'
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
    Rows (sign-ins), GroupedRows (rows kept for them), Pages, Slices, Seconds (wall clock), Throttled (429 responses), Retries, Earliest (oldest createdDateTime
    seen, so the window the log actually holds), From and To (the window asked for, To is the read time because the
    newest slice is open-ended), Days, EventType, Mode (Parallel or Sequential), ThrottleLimit, Duplicates (rows on a
    slice boundary that came back twice), Ranges (one per item in Index order: From, To and SignIns), ReadAt,
    Succeeded and Error. A cache hit keeps the stats of the read that
    filled the cache.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Kind)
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

function ConvertTo-CAInvSignInEvidence {
    <#
    .SYNOPSIS
    Condensed sign-in rows as raw data for a finding: the count and the period under readable names, without the
    internal CAInv fields.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Rows)
    foreach ($row in $Rows) {
        if ($null -eq $row) { continue }
        $item = [ordered]@{ signIns = (Measure-CAInvSignIn $row); firstSeen = (Get-CAInvProperty $row 'CAInvFirstSeen' $row.createdDateTime); lastSeen = $row.createdDateTime }
        foreach ($property in $row.PSObject.Properties) {
            if ($property.Name -notlike 'CAInv*' -and $property.Name -notin @('id', 'createdDateTime')) { $item[$property.Name] = $property.Value }
        }
        [pscustomobject]$item
    }
}

function Get-CAInvSignInDefinition {
    <#
    .SYNOPSIS
    What one kind of sign-in is: its event type and the fields read for it. The one place to add a kind or a field
    for Graph; the Log Analytics rows have their own query (SignInLogAnalytics.ps1) and need a new field there too.
    .DESCRIPTION
    Select is what the checks, LegacyTraffic.ps1 and the Policy impact page use; the full sign-in is large. The
    reader keeps only these fields of each row, and of the nested objects only the parts listed in Nested and in
    PolicyFields, so a field a new use case needs has to be added here or it is dropped.
    Not tokenProtectionStatusDetails in Select: Graph answered 400 BadRequest with it (measured), so a Graph row
    has no token protection code and a token protection failure from Graph stays a block.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Kind)
    $kinds = @{
        # KeepTimes keeps the time of every sign-in, for a reader that counts a shorter window or an hour.
        Interactive    = @{ EventType = 'interactiveUser'; KeepTimes = $true }
        # Read for exactly the window it is used for, so the count is enough.
        NonInteractive = @{ EventType = 'nonInteractiveUser'; KeepTimes = $false }
        # Only the legacy clients, so a busy tenant returns a few rows instead of every token refresh. Graph supports eq
        # on clientAppUsed (Learn, signIn resource type). Learn and the log differ in the casing of MAPI over HTTP.
        NonInteractiveLegacy = @{ EventType = 'nonInteractiveUser'; KeepTimes = $true; LegacyOnly = $true }
        # One sign-in per day: shows whether the log holds sign-ins at all.
        NonInteractiveSample = @{ EventType = 'nonInteractiveUser'; KeepTimes = $false; Top = 1 }
        # The methods of each interactive sign-in (Read-CAInvMethodUsageFromGraph). The whole sign-in is read: beta
        # answers 400 Unsupported Query to authenticationDetails in $select, while without $select every sign-in holds
        # it, the same as the Log Analytics table.
        InteractiveMethod = @{ EventType = 'interactiveUser'; KeepTimes = $false; WholeSignIn = $true }
    }
    if (-not $kinds.ContainsKey($Kind)) { throw "Unknown kind of sign-in '$Kind'. Known: $(($kinds.Keys | Sort-Object) -join ', ')." }
    # Only the fields kept for a whole-sign-in kind; that kind is read without $select (see WholeSignIn below).
    $wholeSignIn = [bool]$kinds[$Kind].WholeSignIn
    @{
        EventType    = $kinds[$Kind].EventType
        KeepTimes    = $kinds[$Kind].KeepTimes
        # Optional: read only these clients, or only the first Top sign-ins of each slice.
        ClientApps   = @(if ($kinds[$Kind].LegacyOnly) { Get-CAInvLegacyClientApp; 'MAPI over HTTP' })
        Top          = [int]$kinds[$Kind].Top
        # WholeSignIn: no $select in the request, so the reader keeps only Select (and not tokenProtectionStatusDetails).
        WholeSignIn  = $wholeSignIn
        Select       = $(if ($wholeSignIn) { 'createdDateTime,userType,correlationId,authenticationDetails' } else { 'id,createdDateTime,appId,appDisplayName,clientAppUsed,conditionalAccessStatus,appliedConditionalAccessPolicies,status,userId,userPrincipalName,signInEventTypes,deviceDetail,location,resourceDisplayName' })
        Nested       = @{
            status                       = @('errorCode', 'failureReason')
            deviceDetail                 = @('operatingSystem', 'isCompliant', 'trustType')
            location                     = @('countryOrRegion')
            tokenProtectionStatusDetails = @('signInSessionStatusCode')
        }
        PolicyFields = @('id', 'displayName', 'result', 'enforcedGrantControls', 'enforcedSessionControls')
    }
}

function Assert-CAInvSignInTenant {
    <#
    .SYNOPSIS
    Throws when the connected Graph tenant is not CAInventory.TenantId (when that setting is set).
    #>
    [CmdletBinding()]
    param()
    # The parallel runspaces cannot call pack helpers, so the tenant is checked by the caller, once, the way
    # Read-CAInvGraph checks it for every other read.
    $expectedTenant = [string](Get-CAInvTarget).TenantId
    if ($expectedTenant) {
        $context = Get-MgContext -ErrorAction Stop
        if (-not $context -or $context.TenantId -ne $expectedTenant) {
            throw 'The connected Graph tenant does not match CAInventory.TenantId.'
        }
    }
}

function Read-CAInvNonInteractiveSignInRange {
    <#
    .SYNOPSIS
    Reads the non-interactive sign-ins of the given ranges from Graph, for the Policy impact page.
    .DESCRIPTION
    Log Analytics is the base of the impact window; Graph reads the periods the workspace misses and the last two
    hours (Read-CAInvImpactLogAnalytics). Each range is [From, To), and a To of $null runs up to now. Not cached:
    the caller decides the ranges and keeps the result for the run. A failed read is rethrown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $Days,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()] [object[]] $Range,
        # The same read, started earlier with Start-CAInvNonInteractiveSignInRange: wait for it instead of reading.
        [AllowNull()] [object] $Started
    )
    try {
        if ($null -eq $Started) { $Started = Start-CAInvNonInteractiveSignInRange -Days $Days -Range $Range }
        $read = Complete-CAInvSignInSlice -Pending $Started
    }
    catch {
        Write-CAInvTrace "signin NonInteractiveRange read failed error=$($_.Exception.Message)"
        throw
    }
    Write-CAInvTrace "signin NonInteractiveRange read done seconds=$([Math]::Round([double]$read.Stats.Seconds, 1)) pages=$($read.Stats.Pages) rows=$($read.Stats.Rows) retries=$($read.Stats.Retries)"
    $read
}

function Start-CAInvNonInteractiveSignInRange {
    <#
    .SYNOPSIS
    Starts the Graph read of Read-CAInvNonInteractiveSignInRange as a job, so Log Analytics can be read meanwhile.
    .DESCRIPTION
    Job is $null in a session that cannot read in parallel; the read then runs when it is completed. The caller
    completes it (Read-CAInvNonInteractiveSignInRange -Started) or stops it (Stop-CAInvSignInSlice).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $Days,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()] [object[]] $Range
    )
    Assert-CAInvSignInTenant
    Write-CAInvTrace "signin NonInteractiveRange read start ranges=$(@($Range).Count)"
    Read-CAInvSignInSlice -Kind NonInteractive -Days $Days -Range $Range -Background
}

function Read-CAInvSignInLog {
    <#
    .SYNOPSIS
    Cache, tenant check and statistics around Read-CAInvSignInSlice for one kind of sign-in.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [ValidateRange(1, 90)] [int] $Days,
        # Runs every slice in this runspace; the parallel runspaces cannot see test stubs or pack helpers.
        [switch] $Sequential,
        # The same read, started earlier with -Background: wait for it instead of reading.
        [AllowNull()] [object] $Started
    )
    # Kept for the whole run and tenant: the checks and the report are far apart, and reading again costs minutes.
    $cache = Get-CAInvRunStore -Name SignIn
    $cached = $cache[$Kind]
    if ($cached -and $cached.Days -eq $Days) {
        # A failed read is kept for the run as well: the next check gets the same error instead of reading again.
        Write-CAInvTrace "signin $Kind cached days=$Days"
        if ($cached.ContainsKey('Record')) { throw $cached.Record }
        return $cached.Rows
    }
    Assert-CAInvSignInTenant
    # A replaced window is let go before the new one is read, so both are never held at once.
    $cache.Remove($Kind)
    $cached = $null
    if (-not $script:CAInvSignInReadStats) { $script:CAInvSignInReadStats = @{} }
    $eventType = (Get-CAInvSignInDefinition -Kind $Kind).EventType
    Write-CAInvTrace "signin $Kind read start days=$Days"
    try {
        $read = if ($Started) { Complete-CAInvSignInSlice -Pending $Started } else { Read-CAInvSignInSlice -Kind $Kind -Days $Days -Sequential:$Sequential }
        Write-CAInvTrace "signin $Kind read done seconds=$([Math]::Round([double]$read.Stats.Seconds, 1)) pages=$($read.Stats.Pages) rows=$($read.Stats.Rows) retries=$($read.Stats.Retries)"
    }
    catch {
        $record = $_
        Write-CAInvTrace "signin $Kind read failed error=$($record.Exception.Message)"
        $script:CAInvSignInReadStats[$Kind] = [pscustomobject]@{
            Kind = $Kind; EventType = $eventType; Days = $Days; ReadAt = [datetime]::UtcNow; Succeeded = $false; Error = $record.Exception.Message
        }
        # Kept for the run, so a later check with the same window gets the same read error without reading again.
        Set-CAInvRunStoreEntry -Name SignIn -Key $Kind -Value @{ Days = $Days; Record = $record }
        throw $record
    }
    $read.Stats | Add-Member -NotePropertyName Kind -NotePropertyValue $Kind -Force
    $script:CAInvSignInReadStats[$Kind] = $read.Stats
    # Stored only after every slice was read, so an error never leaves a half-filled cache behind.
    Set-CAInvRunStoreEntry -Name SignIn -Key $Kind -Value @{ Days = $Days; Rows = $read.Rows }
    $read.Rows
}

function Read-CAInvSignInSlice {
    <#
    .SYNOPSIS
    Reads one kind of user sign-in from the beta sign-in log in one-day slices, up to five at a time.
    .DESCRIPTION
    A page of the sign-in log takes about 8 seconds on average (measured), and up to 45, so slices of one day are read
    in parallel. The reporting API allows 5 requests per 10 seconds per app and tenant (Learn, throttling-limits,
    identity and access reports). Each slice has at most one request in flight, and with the time to handle a page five
    slices come to just under that rate on average (measured); a 429 that still comes (another app reading the same tenant) is honoured, not fought. A page that
    gets 429, 500, 502, 503 or 504, or loses the connection, is retried up to five times, after Retry-After or 5 seconds; a page that times out
    (300 s in the Graph SDK) is asked again up to twice. A slice that still fails stops
    the read with an error; no partial result is returned.

    Each page is condensed as it arrives: a busy tenant repeats the same token refresh all day, and keeping each one
    used more than 30 GB (measured). Sign-ins that are equal in every kept field become one row, over all days, with
    CAInvSignInCount, the newest createdDateTime and CAInvFirstSeen, and for a kind with KeepTimes CAInvTimes (the
    UTC ticks of every sign-in, so a shorter window or an hour can still be counted exactly). Only the fields of
    Get-CAInvSignInDefinition are kept, and equal values are stored once and shared. Rows are read-only.
    What still grows with the tenant: one row (about 3 KB) per different sign-in, 8 bytes per sign-in in CAInvTimes,
    and while a day is read the ids of that day.

    Returns Rows (condensed, newest slice first) and Stats (see Get-CAInvSignInReadStats).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [ValidateRange(1, 90)] [int] $Days,
        # Five matches the reporting API budget of 5 requests per 10 seconds; more would only buy 429s.
        [ValidateRange(1, 5)] [int] $ThrottleLimit = 5,
        [switch] $Sequential,
        # The end of the window; a parameter so a test can pin it.
        [datetimeoffset] $Now = [datetimeoffset]::UtcNow,
        # Instead of the -Days slices: each item has From and To ([datetimeoffset]; $null To = open-ended, up to now).
        # A range is [From, To): the filter is ge From, plus le To only when To is set, as for a day slice.
        [AllowNull()] [object[]] $Range,
        # Starts the read as a job and returns it for Complete-CAInvSignInSlice, instead of Rows and Stats.
        [switch] $Background
    )
    Write-CAInvTrace 'helper Read-CAInvSignInSlice'
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    # Whole seconds, so every boundary written into a filter is exactly the boundary of the next slice.
    $end = [datetimeoffset]::FromUnixTimeSeconds($Now.ToUnixTimeSeconds())
    $start = $end.AddDays(-$Days)
    $definition = Get-CAInvSignInDefinition -Kind $Kind
    $eventType = $definition.EventType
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
    # The spans of the items, newest first: the -Days slices, or the given ranges.
    $spans = if ($null -ne $Range) {
        @($Range | Sort-Object -Property @{ Expression = { [datetimeoffset]$_.From }; Descending = $true } | ForEach-Object {
            [pscustomobject]@{ From = [datetimeoffset]$_.From; To = $(if ($null -ne $_.To) { [datetimeoffset]$_.To } else { $null }) }
        })
    }
    else {
        @(for ($index = 0; $index -lt $Days; $index++) {
            [pscustomobject]@{ From = $end.AddDays(-($index + 1)); To = $(if ($index -gt 0) { $end.AddDays(-$index) } else { $null }) }
        })
    }
    $tracePath = Get-CAInvTracePath
    $traceCheck = if ($tracePath) { [string](Get-CAInvCurrentCheckId) }
    if (-not $traceCheck) { $traceCheck = '-' }
    $items = @(for ($index = 0; $index -lt $spans.Count; $index++) {
        $from = $spans[$index].From
        $to = $spans[$index].To
        # Learn documents ge and le for createdDateTime, so neighbouring slices share their boundary second and a
        # row exactly on it comes back twice; the reader leaves it to the newer slice. The newest slice has no upper bound,
        # so a sign-in logged during the read or a clock that runs behind Graph does not fall outside every slice.
        # The event type is always explicit: beta returns only interactive sign-ins without it, which would hide
        # what is read. Never filter on appliedConditionalAccessPolicies here: Graph then returns 0 rows without
        # an error (measured).
        $filter = 'createdDateTime ge ' + $from.ToString($format, $culture)
        if ($null -ne $to) { $filter += ' and createdDateTime le ' + $to.ToString($format, $culture) }
        $filter += " and signInEventTypes/any(t: t eq '" + $EventType + "')"
        if ($definition.ClientApps.Count -gt 0) {
            $filter += ' and (' + (@($definition.ClientApps | ForEach-Object { "clientAppUsed eq '" + $_.Replace("'", "''") + "'" }) -join ' or ') + ')'
        }
        [pscustomobject]@{
            Index         = $index
            From          = $from
            To            = $to
            # A WholeSignIn kind has no $select: beta answers 400 Unsupported Query to authenticationDetails in it.
            Uri           = 'https://graph.microsoft.com/beta/auditLogs/signIns?$filter=' + [uri]::EscapeDataString($filter) + $(if (-not $definition.WholeSignIn) { '&$select=' + [uri]::EscapeDataString($select) }) + $(if ($definition.Top -gt 0) { '&$top=' + $definition.Top })
            FirstPageOnly = $definition.Top -gt 0
            Headers       = $headers
            MaxRetries    = 5
            # A timeout already cost 300 s, so it gets fewer tries than a quick 429 or 503.
            MaxTimeoutRetries = 2
            FallbackDelay = 5
            MaxDelay      = 120
            KeepTimes     = $definition.KeepTimes
            ImportGraph   = $false
            GraphVersion  = $null
            Abort         = $abort
            # tokenProtectionStatusDetails is not in the Select of a WholeSignIn kind, so it is not kept for it either.
            Fields        = [string[]]($definition.Select -split ',') + @(if (-not $definition.WholeSignIn) { 'tokenProtectionStatusDetails' })
            Nested        = $definition.Nested
            PolicyFields  = [string[]]$definition.PolicyFields
            Shared        = $shared
            Serials       = $serials
            TracePath     = $tracePath
            TraceCheck    = $traceCheck
        }
    })

    # One script block for both paths, so the code a test runs in this runspace is the code the parallel runspaces
    # run. It reads everything from its input object: a parallel runspace sees no pack helper and no caller variable.
    $reader = {
        $slice = $_
        $result = [pscustomobject]@{
            Index = $slice.Index; From = $slice.From; To = $slice.To; Rows = @(); Pages = 0; Throttled = 0
            Retries = 0; Earliest = $null; Seconds = 0; Error = $null; Fault = $false; Aborted = $false; SignIns = 0; Duplicates = 0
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
                elseif ($value -is [datetime]) { $null = $key.Append('d:').Append($value.ToString('o')) }
                elseif ($value -is [string] -or $value -is [ValueType]) { $null = $key.Append($value.GetType().Name).Append(':').Append([string]$value) }
                else { $null = $key.Append((ConvertTo-Json -InputObject $value -Depth 10 -Compress)) }
            }
            $slice.Shared.GetOrAdd($key.ToString(), [pscustomobject]$values)
        }
        function Get-TextHash {
            param([string] $Text)
            [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Text)))
        }
        # The shared, trimmed copy of one field of a JSON sign-in. Turning a whole page into PowerShell objects costs
        # far more time and memory than anything else here, so only a value not seen before is converted.
        function Get-FieldValue {
            param([string] $Name, [System.Text.Json.JsonElement] $Element)
            switch ($Element.ValueKind.ToString()) {
                'Null' { return $null }
                'True' { return $true }
                'False' { return $false }
                'String' { $value = $Element.GetString(); return $slice.Shared.GetOrAdd('s' + $unit + $value, $value) }
            }
            $raw = $Element.GetRawText()
            # Hashed, because the text of a policy list is tens of KB and is kept as long as the read lasts.
            $key = 'r' + $unit + $Name + $unit + (Get-TextHash $raw)
            $known = $null
            if ($slice.Shared.TryGetValue($key, [ref]$known)) { return , $known }
            # Only the kept parts, still as JSON. Equal text is the same value, also when a dropped part differs; then
            # nothing has to be converted.
            $isList = $Name -eq 'appliedConditionalAccessPolicies' -and $Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array
            $names = if ($isList) { $slice.PolicyFields } elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) { $slice.Nested[$Name] } else { $null }
            if ($names) {
                $part = [System.Text.Json.JsonElement]::new()
                $builder = [System.Text.StringBuilder]::new()
                $null = $builder.Append('[')
                foreach ($entry in $(if ($isList) { $Element.EnumerateArray() } else { $Element })) {
                    if ($builder.Length -gt 1) { $null = $builder.Append(',') }
                    if ($entry.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { $null = $builder.Append($entry.GetRawText()); continue }
                    $separator = '{'
                    foreach ($field in $names) {
                        if (-not $entry.TryGetProperty($field, [ref]$part)) { continue }
                        $null = $builder.Append($separator).Append('"').Append($field).Append('":').Append($part.GetRawText())
                        $separator = ','
                    }
                    $null = $builder.Append($(if ($separator -eq '{') { '{}' } else { '}' }))
                }
                $raw = $builder.Append(']').ToString()
            }
            $kept = 'k' + $unit + $Name + $unit + (Get-TextHash $raw)
            $value = $null
            if (-not $slice.Shared.TryGetValue($kept, [ref]$value)) {
                $value = ConvertFrom-Json -InputObject $raw -NoEnumerate
                if ($names) {
                    # An entry is shared too: two lists of 60 policies often differ in only one of them.
                    $entries = [object[]]@(foreach ($entry in $value) { Get-SharedObject -Source $entry -Names $names })
                    # Not through an if expression: that unrolls an empty list or a list of one.
                    if ($isList) { $value = $entries } else { $value = $entries[0] }
                }
                $value = $slice.Shared.GetOrAdd($kept, $value)
            }
            return , $slice.Shared.GetOrAdd($key, $value)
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
                $text = $null
                while ($true) {
                    try {
                        $requestStart = [datetime]::UtcNow
                        $text = Invoke-MgGraphRequest -Method GET -Uri $next -Headers $slice.Headers -OutputType Json -ErrorAction Stop
                        # One trace line per page, written here because parallel runspaces cannot call pack helpers. A line
                        # that cannot be written is left out: it must never look like a failed request.
                        if ($slice.TracePath) {
                            $line = [string]::Format([cultureinfo]::InvariantCulture, '{0:yyyy-MM-ddTHH:mm:ss.fffZ} [{1}] graph slice={2} page={3} seconds={4:0.000} retries={5}{6}',
                                [datetime]::UtcNow, $slice.TraceCheck, $slice.Index, ($result.Pages + 1), ([datetime]::UtcNow - $requestStart).TotalSeconds, $result.Retries, [Environment]::NewLine)
                            $bytes = [System.Text.Encoding]::UTF8.GetBytes($line)
                            for ($try = 0; $try -lt 40; $try++) {
                                # The same exclusive write as Add-CAInvTraceLine: the slices share one file.
                                $stream = $null
                                try { $stream = [System.IO.FileStream]::new($slice.TracePath, 'Append', 'Write', $(if ($IsWindows) { 'Read' } else { 'None' })); $stream.Write($bytes, 0, $bytes.Length); break }
                                catch { [System.Threading.Thread]::Sleep(5) }
                                finally { if ($stream) { $stream.Dispose() } }
                            }
                            # Not written: this slice stops tracing, so it does not wait again for each page.
                            if ($try -ge 40) { $slice.TracePath = $null }
                        }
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
                            # A lost connection, before or during the answer: no response, and the type says so while the
                            # message differs per moment (measured). Asked again like a 503.
                            elseif ($null -eq $response -and $failure.Exception.GetType().Name -eq 'HttpRequestException') { $status = 503 }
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
                if ([string]::IsNullOrWhiteSpace($text)) { throw 'A page of the sign-in log was empty.' }
                $document = [System.Text.Json.JsonDocument]::Parse([string]$text)
                $text = $null
                try {
                    $page = $document.RootElement
                    $signIns = [System.Text.Json.JsonElement]::new()
                    if ($page.ValueKind -ne 'Object' -or -not $page.TryGetProperty('value', [ref]$signIns) -or $signIns.ValueKind -ne 'Array') { throw 'A page of the sign-in log had no value array.' }
                    foreach ($row in $signIns.EnumerateArray()) {
                        $field = [System.Text.Json.JsonElement]::new()
                        $raw = $null
                        $when = $null
                        if ($row.TryGetProperty('createdDateTime', [ref]$field)) {
                            $raw = $field.ToString()
                            $parsed = [datetimeoffset]::MinValue
                            if ([datetimeoffset]::TryParse($raw, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                                $when = $parsed.ToUniversalTime()
                                $raw = $when.UtcDateTime
                            }
                        }
                        # A sign-in in the boundary second also comes back in the next newer slice, which keeps it.
                        if ($null -ne $slice.To -and $null -ne $when -and $when -ge $slice.To) { $result.Duplicates++; continue }
                        $id = if ($row.TryGetProperty('id', [ref]$field)) { $field.ToString() } else { '' }
                        if ($id -and -not $seen.Add($id)) { $result.Duplicates++; continue }
                        $result.SignIns++
                        if ($null -ne $when -and ($null -eq $earliest -or $when -lt $earliest)) { $earliest = $when }

                        $compact = [ordered]@{}
                        $key = [System.Text.StringBuilder]::new()
                        foreach ($name in $slice.Fields) {
                            if (-not $row.TryGetProperty($name, [ref]$field)) { continue }
                            if ($name -eq 'id') { $compact[$name] = $id; continue }
                            if ($name -eq 'createdDateTime') { $compact[$name] = $raw; continue }
                            $value = Get-FieldValue -Name $name -Element $field
                            $compact[$name] = $value
                            $null = $key.Append($unit).Append($name).Append('=')
                            if ($null -eq $value) { $null = $key.Append([char]0) }
                            elseif ($value -is [string] -or $value -is [ValueType]) { $null = $key.Append([string]$value) }
                            else {
                                $serial = $null
                                if (-not $slice.Serials.TryGetValue($value, [ref]$serial)) { $serial = $slice.Serials.GetOrAdd($value, [guid]::NewGuid().ToString('N')) }
                                $null = $key.Append($serial)
                            }
                        }
                        $groupKey = $key.ToString()
                        $group = $null
                        if (-not $groups.TryGetValue($groupKey, [ref]$group)) {
                            $group = @{ Key = $groupKey; Index = $slice.Index; Position = $order.Count; Row = $compact; Count = 0; First = $when; FirstRaw = $raw; Last = $when; LastRaw = $raw; Times = [System.Collections.Generic.List[long]]::new() }
                            $groups[$groupKey] = $group
                            $order.Add($group)
                        }
                        $group.Count++
                        if ($null -ne $when) {
                            if ($null -eq $group.First -or $when -lt $group.First) { $group.First = $when; $group.FirstRaw = $raw }
                            if ($null -eq $group.Last -or $when -gt $group.Last) { $group.Last = $when; $group.LastRaw = $raw }
                            if ($slice.KeepTimes) { $group.Times.Add($when.UtcTicks) }
                        }
                    }
                    $link = [System.Text.Json.JsonElement]::new()
                    $next = if ($page.TryGetProperty('@odata.nextLink', [ref]$link)) { $link.GetString() } else { $null }
                    if ($slice.FirstPageOnly) { $next = $null }
                }
                finally { $document.Dispose() }
            }
            $result.Rows = $order.ToArray()
            $result.Earliest = $earliest
        }
        catch {
            $result.Error = $_.Exception.Message
            # An error in this code itself, not a failed request or a text thrown above. A parallel runspace cannot
            # call Test-CAInvReadError, so the same distinction is made here.
            $result.Fault = $_.Exception -is [System.Management.Automation.RuntimeException] -and
                $_.Exception -isnot [System.Management.Automation.MethodInvocationException] -and
                -not ($_.TargetObject -is [string] -and $_.FullyQualifiedErrorId -eq $_.TargetObject)
            $slice.Abort['Failed'] = $true
        }
        $result.Seconds = [Math]::Round($sliceWatch.Elapsed.TotalSeconds, 1)
        $result
    }

    $mode = 'Sequential'
    # One item gains nothing from a runspace of its own, unless the caller goes on with something else meanwhile.
    if (-not $Sequential -and $ThrottleLimit -gt 1 -and ($items.Count -gt 1 -or $Background)) {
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
    $pending = [pscustomobject]@{
        Items = $items; Reader = $reader; Mode = $mode; ThrottleLimit = $ThrottleLimit; Job = $null; Abort = $abort; Watch = $watch
        Definition = $definition; Days = $Days; Start = $start; End = $end
    }
    if (-not $Background) { return Complete-CAInvSignInSlice -Pending $pending }
    if ($mode -eq 'Parallel') { $pending.Job = $items | ForEach-Object -Parallel $reader -ThrottleLimit $ThrottleLimit -AsJob }
    $pending
}

function Stop-CAInvSignInSlice {
    <#
    .SYNOPSIS
    Stops a read of Read-CAInvSignInSlice -Background whose result is no longer needed. Nothing happens when it is done.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Pending)
    if ($null -eq $Pending -or $null -eq $Pending.Job) { return }
    Write-CAInvTrace 'helper Stop-CAInvSignInSlice'
    $Pending.Abort['Failed'] = $true
    Remove-Job -Job $Pending.Job -Force -ErrorAction Ignore
    $Pending.Job = $null
}

function Complete-CAInvSignInSlice {
    <#
    .SYNOPSIS
    Reads or waits for the slices prepared by Read-CAInvSignInSlice, merges them and returns Rows and Stats.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Pending)
    Write-CAInvTrace "helper Complete-CAInvSignInSlice background=$($null -ne $Pending.Job)"
    $items = $Pending.Items
    $reader = $Pending.Reader
    $mode = $Pending.Mode
    $ThrottleLimit = $Pending.ThrottleLimit
    $definition = $Pending.Definition
    $eventType = $definition.EventType
    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $culture = [cultureinfo]::InvariantCulture
    $merged = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $merge = {
        # Merged per slice and then let go, so at most one copy of a sign-in that comes back every day is held.
        foreach ($group in $_.Rows) {
            $known = $null
            if (-not $merged.TryGetValue($group.Key, [ref]$known)) { $merged[$group.Key] = $group; continue }
            $known.Count += $group.Count
            $known.Times.AddRange($group.Times)
            if ($null -ne $group.First -and ($null -eq $known.First -or $group.First -lt $known.First)) { $known.First = $group.First; $known.FirstRaw = $group.FirstRaw }
            if ($null -ne $group.Last -and ($null -eq $known.Last -or $group.Last -gt $known.Last)) { $known.Last = $group.Last; $known.LastRaw = $group.LastRaw }
            # Slices finish in any order; the place in the newest one decides the order of the rows.
            if ($group.Index -lt $known.Index) { $known.Index = $group.Index; $known.Position = $group.Position }
        }
        $_.Rows = $null
        $_
    }
    $seconds = $null
    $results = @(if ($Pending.Job) {
        Receive-Job -Job $Pending.Job -Wait | ForEach-Object -Process $merge
        # The read itself, without the time its result waited for the caller.
        if ($Pending.Job.PSBeginTime -and $Pending.Job.PSEndTime) { $seconds = ($Pending.Job.PSEndTime - $Pending.Job.PSBeginTime).TotalSeconds }
        Remove-Job -Job $Pending.Job -Force -ErrorAction Ignore
        $Pending.Job = $null
    }
    elseif ($mode -eq 'Parallel') {
        $items | ForEach-Object -Parallel $reader -ThrottleLimit $ThrottleLimit | ForEach-Object -Process $merge
    }
    else {
        $items | ForEach-Object -Process $reader | ForEach-Object -Process $merge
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
        $text = "The $EventType sign-in log could not be read completely; $what"
        if ($failed.Count -gt 0 -and $failed[0].Fault) { throw [System.InvalidOperationException]::new($text) }
        throw "$text$(Get-CAInvImpactReadHint $text)"
    }
    if ($null -eq $seconds) { $seconds = $Pending.Watch.Elapsed.TotalSeconds }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($group in @($merged.Values | Sort-Object { $_.Index }, { $_.Position })) {
        $row = $group.Row
        if ($row.Contains('createdDateTime')) { $row['createdDateTime'] = $group.LastRaw }
        $row['CAInvSignInCount'] = [int]$group.Count
        $row['CAInvFirstSeen'] = $group.FirstRaw
        if ($definition.KeepTimes) { $row['CAInvTimes'] = $group.Times.ToArray() }
        $rows.Add([pscustomobject]$row)
    }
    $earliest = @($results | Where-Object { $null -ne $_.Earliest } | ForEach-Object { $_.Earliest } | Sort-Object | Select-Object -First 1)
    $stats = [pscustomobject]@{
        EventType     = $EventType
        Days          = $Pending.Days
        From          = $Pending.Start
        To            = $Pending.End
        Earliest      = $(if ($earliest.Count -gt 0) { $earliest[0] } else { $null })
        Rows          = [int](($results | Measure-Object -Property SignIns -Sum).Sum)
        GroupedRows   = $rows.Count
        Pages         = [int](($results | Measure-Object -Property Pages -Sum).Sum)
        Slices        = $results.Count
        Seconds       = [Math]::Round($seconds, 1)
        Throttled     = [int](($results | Measure-Object -Property Throttled -Sum).Sum)
        Retries       = [int](($results | Measure-Object -Property Retries -Sum).Sum)
        Duplicates    = [int](($results | Measure-Object -Property Duplicates -Sum).Sum)
        Mode          = $mode
        ThrottleLimit = $(if ($mode -eq 'Parallel') { $ThrottleLimit } else { 1 })
        ReadAt        = [datetime]::UtcNow
        Succeeded     = $true
        Error         = $null
        # One per item in Index order: what each range or day slice returned, so a caller can tie it to its period.
        Ranges        = [object[]]@($results | ForEach-Object { [pscustomobject]@{ From = $_.From; To = $_.To; SignIns = $_.SignIns } })
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Stats = $stats }
}
