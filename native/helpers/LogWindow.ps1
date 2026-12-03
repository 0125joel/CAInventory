function Read-CaiLogWindow {
    [CmdletBinding()]
    param()
    $desired = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($desired -lt 1 -or $desired -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
    $diagnostics = Read-CaiArm -Path '/providers/microsoft.aadiam/diagnosticSettings' -ApiVersion '2017-04-01-preview'
    if (-not $diagnostics.PSObject.Properties['value'] -or $null -eq $diagnostics.value) {
        throw 'Diagnostic settings did not contain a value array.'
    }
    $settings = @($diagnostics.value)
    $ids = @($settings | ForEach-Object { Get-CaiProperty $_ 'properties.workspaceId' '' } | Where-Object { $_ } | Sort-Object -Unique)
    $configured = [string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')
    if ($ids.Count -eq 0) {
        if ($configured) { throw 'The configured workspace is not present in the diagnostic settings.' }
        $license = Get-CaiLicense
        $retention = if ($license.EntraIdP1) { 30 } else { 7 }
        return [pscustomobject]@{
            Source='Graph'; Desired=$desired; Retention=$retention
            Effective=[Math]::Min($desired, $retention); Workspace=$null; Categories=@()
        }
    }
    $workspaces = @(foreach ($id in $ids) {
        if ($id -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$') {
            throw "Invalid Log Analytics workspace resource ID '$id'."
        }
        $workspace = Read-CaiArm -Path $id -ApiVersion '2023-09-01'
        $customer = [string](Get-CaiProperty $workspace 'properties.customerId' '')
        $customerGuid = [guid]::Empty
        if (-not [guid]::TryParse($customer, [ref]$customerGuid) -or $customerGuid -eq [guid]::Empty) {
            throw "Workspace '$id' has no valid customer ID."
        }
        $table = Read-CaiArm -Path "$id/tables/SigninLogs" -ApiVersion '2022-10-01'
        $days = Get-CaiProperty $table 'properties.retentionInDays'
        $retentionSource = 'SignInLogs table'
        if ($null -eq $days) {
            $days = Get-CaiProperty $workspace 'properties.retentionInDays'
            $retentionSource = 'workspace default (table inherits)'
        }
        $retention = 0
        if (-not [int]::TryParse([string]$days, [ref]$retention) -or $retention -lt 1) {
            throw "Neither the SigninLogs table nor workspace '$id' has a valid retention."
        }
        $categories = @(foreach ($setting in $settings) {
            if ((Get-CaiProperty $setting 'properties.workspaceId' '') -ne $id) { continue }
            $logs = Get-CaiProperty $setting 'properties.logs'
            if ($null -eq $logs) { throw "Diagnostic settings for '$id' have no log categories." }
            foreach ($log in $logs) {
                if ($log.enabled -isnot [bool] -or -not $log.category) {
                    throw "A diagnostic log category for '$id' is incomplete."
                }
                if ($log.enabled) { [string]$log.category }
            }
        })
        $categories = @($categories | Sort-Object -Unique)
        [pscustomobject]@{
            ResourceId=$id; CustomerId=$customerGuid.ToString(); Retention=$retention
            TotalRetention=Get-CaiProperty $table 'properties.totalRetentionInDays'
            RetentionSource=$retentionSource; Categories=$categories
        }
    })
    if ($configured) {
        $selected = @($workspaces | Where-Object { $_.CustomerId -eq $configured })
        if ($selected.Count -ne 1) { throw 'The configured workspace customer ID does not uniquely match a diagnostic workspace.' }
    }
    elseif ($workspaces.Count -eq 1) { $selected = @($workspaces[0]) }
    else { throw 'Multiple diagnostic workspaces exist; set CAInventory.WorkspaceId to select one explicitly.' }
    $chosen = $selected[0]
    [pscustomobject]@{
        Source='Log Analytics'; Desired=$desired; Retention=$chosen.Retention
        Effective=[Math]::Min($desired, $chosen.Retention); Workspace=$chosen.ResourceId; Categories=$chosen.Categories
    }
}
