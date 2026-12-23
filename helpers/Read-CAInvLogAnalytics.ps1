function Read-CAInvLogAnalytics {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Query)
    Receive-CAInvLogAnalyticsQuery -Started (Start-CAInvLogAnalyticsQuery -Query $Query)
}

function Start-CAInvLogAnalyticsQuery {
    <#
    .SYNOPSIS
    Sends one Log Analytics query and returns what Receive-CAInvLogAnalyticsQuery needs to check and convert the answer.
    .DESCRIPTION
    With -Background the request runs as a job (Job), so several queries can run at once; without it the answer is there
    on return. The checks and the conversion are in Receive-CAInvLogAnalyticsQuery for both, because a job cannot call
    pack helpers. The caller stops and removes a job it does not receive.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Query,
        [switch] $Background,
        # A parameter so a test can use a local server.
        [string] $Endpoint = 'https://api.loganalytics.io'
    )
    # A wildcard union, table(), search or find reads tables that the denial check cannot name, so a denied table could
    # be missing without a trace. Such a query is a read error, never a partial result. Checked before any request.
    if ($Query -match '(?i)\bunion\b[^|]*\*' -or $Query -match '(?i)\btable\s*\(' -or $Query -match '(?i)\b(search|find)\b') {
        throw 'The query reads tables through a wildcard union, table(), search or find, so Log Analytics cannot show which tables this account may not read. The result is treated as incomplete.'
    }
    # The CA.Inv.LogAnalytics connection wins; without it the Azure connection is used.
    $state = if (Test-CAInvLogAnalyticsConnection) { Get-MtConnectionState -Service 'CA.Inv.LogAnalytics' } else { Get-CAInvAzureLogAnalyticsState }
    if (-not $state) {
        throw [System.Management.Automation.ErrorRecord]::new(
            [System.InvalidOperationException]::new('Log Analytics cannot be read: connect Azure to the tenant; when several workspaces receive sign-in logs, select the subscription of one or set CAInventory.WorkspaceId.'),
            'CAInvNotConnectedLogAnalytics', 'ConnectionError', $null)
    }
    # The cache is set while MP.CA.Inv.Report-01 or a check under a target set runs; the key includes the workspace.
    Clear-CAInvOwnedReadCache
    $cacheKey = $null
    if ($script:CAInvReadCache) {
        $cacheKey = 'law|' + $state.WorkspaceId + '|' + $Query
        if ($script:CAInvReadCache.ContainsKey($cacheKey)) { Write-CAInvTrace 'law cached'; return [pscustomobject]@{ Query = $Query; CacheKey = $cacheKey; Cached = $true; Job = $null; Answer = $null } }
    }
    $token = if ($state.Token -is [Security.SecureString]) {
        [System.Net.NetworkCredential]::new('', $state.Token).Password
    }
    else { [string]$state.Token }
    $shortQuery = ($Query -replace '\s+', ' ').Trim()
    if ($shortQuery.Length -gt 200) { $shortQuery = $shortQuery.Substring(0, 200) + '...' }
    Write-CAInvTrace "law start query=$shortQuery"
    $request = [pscustomobject]@{
        Uri     = "$Endpoint/v1/workspaces/$($state.WorkspaceId)/query"
        Headers = @{ Authorization = "Bearer $token"; Prefer = 'include-permissions=true' }
        Body    = @{ query = $Query } | ConvertTo-Json -Compress
    }
    # One script block for both paths, so a test in this runspace runs the code the job runs.
    $send = {
        $request = $_
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $answer = [pscustomobject]@{ Response = $null; Record = $null; Seconds = 0.0 }
        try { $answer.Response = Invoke-RestMethod -Method Post -Uri $request.Uri -Headers $request.Headers -ContentType 'application/json' -Body $request.Body -ErrorAction Stop }
        catch { $answer.Record = $_ }
        $answer.Seconds = $watch.Elapsed.TotalSeconds
        $answer
    }
    $started = [pscustomobject]@{ Query = $Query; CacheKey = $cacheKey; Cached = $false; Job = $null; Answer = $null }
    if ($Background) { $started.Job = $request | ForEach-Object -Parallel $send -ThrottleLimit 1 -AsJob }
    else { $started.Answer = $request | ForEach-Object -Process $send }
    $started
}

function Receive-CAInvLogAnalyticsQuery {
    <#
    .SYNOPSIS
    Waits for a query of Start-CAInvLogAnalyticsQuery and returns its rows; throws when the answer is not complete.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Started)
    $cacheKey = $Started.CacheKey
    if ($Started.Cached) { return $script:CAInvReadCache[$cacheKey] }
    $Query = $Started.Query
    $answer = if ($Started.Job) { Receive-Job -Job $Started.Job -Wait -AutoRemoveJob } else { $Started.Answer }
    if ($null -eq $answer) { throw 'The Log Analytics query stopped without an answer.' }
    $seconds = ([double]$answer.Seconds).ToString('0.000', [cultureinfo]::InvariantCulture)
    if ($answer.Record) {
        Write-CAInvTrace "law failed seconds=$seconds error=$($answer.Record.Exception.Message)"
        throw (ConvertTo-CAInvReadError -ErrorRecord $answer.Record)
    }
    $response = $answer.Response
    $errorDetail = Get-CAInvProperty $response 'error'
    if ($null -eq $response -or $errorDetail) {
        Write-CAInvTrace "law failed seconds=$seconds error=incomplete answer"
        throw "Log Analytics did not return complete query evidence: $($errorDetail | ConvertTo-Json -Depth 10 -Compress)"
    }
    if ($null -eq (Get-CAInvProperty $response 'tables')) { throw 'Log Analytics response has no tables.' }
    # Learn: without access to a table the API still answers 200 and silently leaves that table out. A denied table
    # that the query uses means the answer is incomplete, so it is a read error and never an empty result.
    $denied = @(foreach ($section in @('resources', 'dataSources')) {
        foreach ($entry in @(Get-CAInvProperty $response "permissions.$section" @())) {
            foreach ($table in @(Get-CAInvProperty $entry 'denyTables' @())) { [string]$table }
        }
    }) | Where-Object { $_ } | Select-Object -Unique
    $used = @($denied | Where-Object { $Query -match ('\b' + [regex]::Escape($_) + '\b') })
    if ($used.Count -gt 0) {
        Write-CAInvTrace "law incomplete seconds=$seconds denied=$($used -join ',')"
        throw "Log Analytics does not let this account read the table(s) $($used -join ', '), so the query result is incomplete. Give the account read access to these tables (for example Log Analytics Reader on the workspace)."
    }
    $result = @(foreach ($table in $response.tables) {
        foreach ($row in $table.rows) {
            if ($row.Count -ne $table.columns.Count) { throw 'Log Analytics row does not match its column schema.' }
            $item = [ordered]@{}
            for ($index = 0; $index -lt $table.columns.Count; $index++) {
                $item[$table.columns[$index].name] = $row[$index]
            }
            [pscustomobject]$item
        }
    })
    Write-CAInvTrace "law read rows=$($result.Count) seconds=$seconds"
    if ($cacheKey -and $script:CAInvReadCache) { $script:CAInvReadCache[$cacheKey] = $result }
    $result
}

function Get-CAInvAzureLogAnalyticsState {
    <#
    .SYNOPSIS
    Returns a Log Analytics token and workspace from the Azure connection, or $null when that is not possible.
    #>
    [CmdletBinding()]
    param()
    $context = try { Get-AzContext -ErrorAction Stop } catch { $null }
    $target = Get-CAInvTarget -ResolveWorkspace
    if (-not $context -or $context.Environment.Name -ne 'AzureCloud' -or -not $target.WorkspaceId -or $context.Tenant.Id -ne $target.TenantId) { return $null }
    $cached = $script:CAInvAzureLogAnalytics
    if ($cached -and $cached.TenantId -eq $target.TenantId -and $cached.WorkspaceId -eq $target.WorkspaceId -and
        [datetimeoffset]$cached.ExpiresOn -gt [datetimeoffset]::UtcNow.AddMinutes(5)) { return $cached }
    $token = try { Get-CAInvLogAnalyticsToken } catch { Write-Verbose $_.Exception.Message; return $null }
    $script:CAInvAzureLogAnalytics = [pscustomobject]@{
        Token = $token.Token; ExpiresOn = $token.ExpiresOn; TenantId = $target.TenantId; WorkspaceId = $target.WorkspaceId
    }
    $script:CAInvAzureLogAnalytics
}
