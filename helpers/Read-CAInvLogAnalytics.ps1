function Read-CAInvLogAnalytics {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Query)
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
        if ($script:CAInvReadCache.ContainsKey($cacheKey)) { return $script:CAInvReadCache[$cacheKey] }
    }
    $token = if ($state.Token -is [Security.SecureString]) {
        [System.Net.NetworkCredential]::new('', $state.Token).Password
    }
    else { [string]$state.Token }
    try {
        $response = Invoke-RestMethod -Method Post `
            -Uri "https://api.loganalytics.io/v1/workspaces/$($state.WorkspaceId)/query" `
            -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' `
            -Body (@{ query = $Query } | ConvertTo-Json -Compress) -ErrorAction Stop
    }
    catch { throw (ConvertTo-CAInvReadError -ErrorRecord $_) }
    $errorDetail = Get-CAInvProperty $response 'error'
    if ($null -eq $response -or $errorDetail) {
        throw "Log Analytics did not return complete query evidence: $($errorDetail | ConvertTo-Json -Depth 10 -Compress)"
    }
    if ($null -eq (Get-CAInvProperty $response 'tables')) { throw 'Log Analytics response has no tables.' }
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
    if ($cacheKey) { $script:CAInvReadCache[$cacheKey] = $result }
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
