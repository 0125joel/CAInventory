function Read-CAInvLogAnalytics {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Query)
    if (-not (Test-CAInvLogAnalyticsConnection)) {
        throw [System.Management.Automation.ErrorRecord]::new(
            [System.InvalidOperationException]::new('CA.Inv.LogAnalytics is not connected to the configured tenant and workspace, or its token has expired.'),
            'CAInvNotConnectedLogAnalytics', 'ConnectionError', $null)
    }
    $state = Get-MtConnectionState -Service 'CA.Inv.LogAnalytics'
    # The cache is only set while MP.CA.Inv.Report-01 runs; the key includes the workspace.
    $cacheKey = $null
    if ($script:CAInvReadCache) {
        $cacheKey = 'law|' + $state.WorkspaceId + '|' + $Query
        if ($script:CAInvReadCache.ContainsKey($cacheKey)) { return $script:CAInvReadCache[$cacheKey] }
    }
    $token = if ($state.Token -is [Security.SecureString]) {
        [System.Net.NetworkCredential]::new('', $state.Token).Password
    }
    else { [string]$state.Token }
    $response = Invoke-RestMethod -Method Post `
        -Uri "https://api.loganalytics.io/v1/workspaces/$($state.WorkspaceId)/query" `
        -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' `
        -Body (@{ query = $Query } | ConvertTo-Json -Compress) -ErrorAction Stop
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
