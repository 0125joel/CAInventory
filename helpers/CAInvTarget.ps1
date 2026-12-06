function Get-CAInvTarget {
    <#
    .SYNOPSIS
    Returns the tenant and Log Analytics workspace this run targets.

    .DESCRIPTION
    The CAInventory.TenantId and CAInventory.WorkspaceId settings win. When a setting is empty, the value the
    CA.Inv.LogAnalytics connection was made with is used, so a connection made with -ServiceSetting or
    Connections.CA.Inv.LogAnalytics in the Maester config needs no second setting. When no tenant is set either
    way, the tenant of the Graph connection is used, so ARM reads must match the tenant Graph reads. An empty
    WorkspaceId means not selected.
    #>
    [CmdletBinding()]
    param()
    $tenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    $workspace = [string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')
    $state = Get-MtConnectionState -Service 'CA.Inv.LogAnalytics'
    if ($state) {
        if (-not $tenant) { $tenant = [string]$state.TenantId }
        if (-not $workspace) { $workspace = [string]$state.WorkspaceId }
    }
    if (-not $tenant) {
        $graph = try { Get-MgContext -ErrorAction Stop } catch { $null }
        if ($graph) { $tenant = [string]$graph.TenantId }
    }
    [pscustomobject]@{ TenantId = $tenant; WorkspaceId = $workspace }
}
