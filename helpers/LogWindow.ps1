function Read-CAInvLogWindow {
    <#
    .SYNOPSIS
    The sign-in log window of the run (Read-CAInvLogWindowCore), read once per run and tenant.
    .DESCRIPTION
    Most Log Analytics checks and the report ask for the window, and each read is several ARM calls. The returned
    object is shared between the callers and must be treated as read-only.
    #>
    [CmdletBinding()]
    param()
    $lookback = [string](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    $key = "LogWindow|$lookback"
    $kept = Get-CAInvSharedEntry -Key $key
    if ($null -ne $kept) { return $kept.Value }
    try { $value = Read-CAInvLogWindowCore }
    catch { Set-CAInvSharedEntry -Key $key -Record $_; throw }
    Set-CAInvSharedEntry -Key $key -Value $value
    $value
}

function Read-CAInvLogWindowCore {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvLogWindow'
    $desired = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($desired -lt 1 -or $desired -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
    $diagnostics = Read-CAInvArm -Path '/providers/microsoft.aadiam/diagnosticSettings' -ApiVersion '2017-04-01-preview'
    if (-not $diagnostics.PSObject.Properties['value'] -or $null -eq $diagnostics.value) {
        throw 'Diagnostic settings did not contain a value array.'
    }
    $settings = @($diagnostics.value)
    $ids = @($settings | ForEach-Object { Get-CAInvProperty $_ 'properties.workspaceId' '' } | Where-Object { $_ } | Sort-Object -Unique)
    $configured = [string](Get-CAInvTarget -ResolveWorkspace).WorkspaceId
    # A workspace that was deleted still sits in the diagnostic settings. Logs cannot land there, so it counts as absent.
    $gone = [System.Collections.Generic.List[string]]::new()
    # A workspace that this account cannot read (no access, or its subscription is not found) is not proven absent.
    $closed = [System.Collections.Generic.List[object]]::new()
    $goneText = 'A workspace that the diagnostic settings send logs to no longer exists.'
    if ($ids.Count -eq 0) {
        if ($configured) { throw 'The configured workspace is not present in the diagnostic settings.' }
        $license = Get-CAInvLicense
        $retention = if ($license.EntraIdP1) { 30 } else { 7 }
        return [pscustomobject]@{
            Source='Graph'; Desired=$desired; Retention=$retention
            Effective=[Math]::Min($desired, $retention); Workspace=$null; Categories=@(); GoneWorkspaces=@()
        }
    }
    $workspaces = @(foreach ($id in $ids) {
        if ($id -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$') {
            throw "Invalid Log Analytics workspace resource ID '$id'."
        }
        try {
            $workspace = Read-CAInvArm -Path $id -ApiVersion '2023-09-01'
            $table = Read-CAInvTableRetention -WorkspaceResourceId $id -Table 'SigninLogs' -Workspace $workspace
        }
        catch {
            if ($_.Exception.Data['CAInvArmGone'] -eq $true) { $gone.Add($id); continue }
            if ($_.Exception.Data['CAInvArmStatus'] -notin 401, 403, 404) { throw }
            $closed.Add([pscustomobject]@{ ResourceId = $id; Reason = $_.Exception.Message; Record = $_ })
            continue
        }
        $customer = [string](Get-CAInvProperty $workspace 'properties.customerId' '')
        $customerGuid = [guid]::Empty
        if (-not [guid]::TryParse($customer, [ref]$customerGuid) -or $customerGuid -eq [guid]::Empty) {
            throw "Workspace '$id' has no valid customer ID."
        }
        $retention = $table.Retention
        $retentionSource = $table.RetentionSource
        $categories = @(foreach ($setting in $settings) {
            if ((Get-CAInvProperty $setting 'properties.workspaceId' '') -ne $id) { continue }
            $logs = Get-CAInvProperty $setting 'properties.logs'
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
            TotalRetention=$table.TotalRetention
            RetentionSource=$retentionSource; Categories=$categories
        }
    })
    if ($workspaces.Count -eq 0 -and $closed.Count -gt 0) { throw $closed[0].Record }
    if ($workspaces.Count -eq 0) {
        if ($configured) { throw "The configured workspace is not present in the diagnostic settings. $goneText" }
        $license = Get-CAInvLicense
        $retention = if ($license.EntraIdP1) { 30 } else { 7 }
        return [pscustomobject]@{
            Source='Graph'; Desired=$desired; Retention=$retention
            Effective=[Math]::Min($desired, $retention); Workspace=$null; Categories=@(); GoneWorkspaces=@($gone)
        }
    }
    if ($configured) {
        $selected = @($workspaces | Where-Object { $_.CustomerId -eq $configured })
        if ($selected.Count -ne 1) {
            # The configured workspace can be the one that cannot be read.
            if ($closed.Count -gt 0) { throw $closed[0].Record }
            $more = if ($gone.Count -gt 0) { " $goneText" } else { '' }
            throw "The configured workspace customer ID does not uniquely match a diagnostic workspace.$more"
        }
    }
    elseif ($workspaces.Count -eq 1) { $selected = @($workspaces[0]) }
    else { throw 'Several workspaces receive Entra logs: select the subscription of one with Set-AzContext, or set CAInventory.WorkspaceId.' }
    $chosen = $selected[0]
    # Only a workspace that gets the same sign-in logs can take the place of one that cannot be read.
    $signInLogs = 'SignInLogs', 'NonInteractiveUserSignInLogs'
    if (-not $configured) {
        foreach ($item in $closed) {
            $sent = @($settings | Where-Object { (Get-CAInvProperty $_ 'properties.workspaceId' '') -eq $item.ResourceId } | ForEach-Object { Get-CAInvProperty $_ 'properties.logs' @() } | Where-Object { $_.enabled -eq $true } | ForEach-Object { if ([string](Get-CAInvProperty $_ 'categoryGroup' '') -eq 'allLogs') { $signInLogs } else { [string]$_.category } })
            if (@($signInLogs | Where-Object { $_ -in $sent -and $_ -notin $chosen.Categories }).Count -gt 0) { throw $item.Record }
        }
    }
    # The run reads one workspace; the others that receive sign-in logs are only named.
    $others = @($workspaces | Where-Object { $_.ResourceId -ne $chosen.ResourceId -and @($_.Categories | Where-Object { $_ -in 'SignInLogs', 'NonInteractiveUserSignInLogs' }).Count -gt 0 } | ForEach-Object ResourceId)
    [pscustomobject]@{
        Source='Log Analytics'; Desired=$desired; Retention=$chosen.Retention
        Effective=[Math]::Min($desired, $chosen.Retention); Workspace=$chosen.ResourceId; Categories=$chosen.Categories; GoneWorkspaces=@($gone)
        OtherWorkspaces=$others; UnreadWorkspaces=@($closed | Select-Object ResourceId, Reason)
    }
}

function Format-CAInvUnreadWorkspaceNote {
    <#
    .SYNOPSIS
    Names the workspaces of the diagnostic settings that could not be read, while another one is used. Empty when none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Window)
    $closed = @(Get-CAInvProperty $Window 'UnreadWorkspaces' @())
    if ($closed.Count -eq 0) { return '' }
    $names = @($closed | ForEach-Object { "$(([string]$_.ResourceId -split '/')[-1]) ($(if ([string]$_.Reason -match 'HTTP \d+') { $Matches[0] } else { 'not read' }))" }) -join ', '
    "The diagnostic settings also send logs to $names. This account cannot read it, so this check used $(([string]$Window.Workspace -split '/')[-1])."
}

function Format-CAInvGoneWorkspaceNote {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Window)
    $gone = @(Get-CAInvProperty $Window 'GoneWorkspaces' @())
    if ($Window.Source -ne 'Graph' -or $gone.Count -eq 0) { return '' }
    $names = @($gone | ForEach-Object { ([string]$_ -split '/')[-1] }) -join ', '
    "The workspace that the diagnostic settings send logs to no longer exists ($names), so the sign-in log from Graph is used ($($Window.Effective) days)."
}

function Read-CAInvTableRetention {
    <#
    .SYNOPSIS
    Reads the interactive retention (days queryable with KQL) and the plan of one table in a workspace through ARM.
    .DESCRIPTION
    A table without its own retention inherits the workspace default, which is then read from -Workspace (or
    through ARM when it is not passed). Plan is Analytics, Basic or Auxiliary as ARM reports it, or empty.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $WorkspaceResourceId,
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_]+$')] [string] $Table,
        [AllowNull()] [object] $Workspace
    )
    Write-CAInvTrace 'helper Read-CAInvTableRetention'
    $read = Read-CAInvArm -Path "$WorkspaceResourceId/tables/$Table" -ApiVersion '2022-10-01'
    $days = Get-CAInvProperty $read 'properties.retentionInDays'
    $source = if ($Table -eq 'SigninLogs') { 'SignInLogs table' } else { "$Table table" }
    if ($null -eq $days) {
        if ($null -eq $Workspace) { $Workspace = Read-CAInvArm -Path $WorkspaceResourceId -ApiVersion '2023-09-01' }
        $days = Get-CAInvProperty $Workspace 'properties.retentionInDays'
        $source = 'workspace default (table inherits)'
    }
    $retention = 0
    if (-not [int]::TryParse([string]$days, [ref]$retention) -or $retention -lt 1) {
        throw "Neither the $Table table nor workspace '$WorkspaceResourceId' has a valid retention."
    }
    [pscustomobject]@{
        Retention       = $retention
        RetentionSource = $source
        TotalRetention  = Get-CAInvProperty $read 'properties.totalRetentionInDays'
        Plan            = [string](Get-CAInvProperty $read 'properties.plan' '')
    }
}
