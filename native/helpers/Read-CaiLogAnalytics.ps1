function Read-CaiLogAnalytics {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Query)
    if (-not (Test-CaiLogAnalyticsConnection)) {
        throw 'CAI.LogAnalytics is not connected to the configured tenant and workspace, or its token has expired.'
    }
    $state = Get-MtConnectionState -Service 'CAI.LogAnalytics'
    $token = if ($state.Token -is [Security.SecureString]) {
        [System.Net.NetworkCredential]::new('', $state.Token).Password
    }
    else { [string]$state.Token }
    $response = Invoke-RestMethod -Method Post `
        -Uri "https://api.loganalytics.io/v1/workspaces/$($state.WorkspaceId)/query" `
        -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' `
        -Body (@{ query = $Query } | ConvertTo-Json -Compress) -ErrorAction Stop
    $errorDetail = Get-CaiProperty $response 'error'
    if ($null -eq $response -or $errorDetail) {
        throw "Log Analytics did not return complete query evidence: $($errorDetail | ConvertTo-Json -Depth 10 -Compress)"
    }
    if ($null -eq (Get-CaiProperty $response 'tables')) { throw 'Log Analytics response has no tables.' }
    foreach ($table in $response.tables) {
        foreach ($row in $table.rows) {
            if ($row.Count -ne $table.columns.Count) { throw 'Log Analytics row does not match its column schema.' }
            $item = [ordered]@{}
            for ($index = 0; $index -lt $table.columns.Count; $index++) {
                $item[$table.columns[$index].name] = $row[$index]
            }
            [pscustomobject]$item
        }
    }
}
