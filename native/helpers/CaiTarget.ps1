function Get-CaiTarget {
    <#
    .SYNOPSIS
    Returns the tenant and Log Analytics workspace this run targets.

    .DESCRIPTION
    The CAInventory.TenantId and CAInventory.WorkspaceId settings win. When a setting is empty, the value the
    CAI.LogAnalytics connection was made with is used, so a connection made with -ServiceSetting or
    Connections.CAI.LogAnalytics in the Maester config needs no second setting. Empty means not selected.
    #>
    [CmdletBinding()]
    param()
    $tenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    $workspace = [string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')
    $state = Get-MtConnectionState -Service 'CAI.LogAnalytics'
    if ($state) {
        if (-not $tenant) { $tenant = [string]$state.TenantId }
        if (-not $workspace) { $workspace = [string]$state.WorkspaceId }
    }
    [pscustomobject]@{ TenantId = $tenant; WorkspaceId = $workspace }
}
