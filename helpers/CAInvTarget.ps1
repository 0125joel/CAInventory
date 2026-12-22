function Get-CAInvTarget {
    <#
    .SYNOPSIS
    Returns the tenant and Log Analytics workspace this run targets.

    .DESCRIPTION
    The CAInventory.TenantId and CAInventory.WorkspaceId settings win. When a setting is empty, the value the
    CA.Inv.LogAnalytics connection was made with is used, so a connection made with -ServiceSetting or
    Connections.CA.Inv.LogAnalytics in the Maester config needs no second setting. When no tenant is set either
    way, the tenant of the Graph connection is used, so ARM reads must match the tenant Graph reads.
    With -ResolveWorkspace and no workspace from a setting or the connection, the workspace that receives the
    Entra sign-in logs is found through the Azure connection (Find-CAInvLogAnalyticsWorkspace), once per tenant and
    selected subscription.
    An empty WorkspaceId means not selected; with -ResolveWorkspace, WorkspaceReason then says why.
    #>
    [CmdletBinding()]
    param([switch] $ResolveWorkspace)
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
    $reason = ''
    if ($ResolveWorkspace -and -not $workspace -and $tenant) {
        if (-not $script:CAInvFoundWorkspace) { $script:CAInvFoundWorkspace = @{} }
        $context = try { Get-AzContext -ErrorAction Stop } catch { $null }
        if (-not $context -or $context.Environment.Name -ne 'AzureCloud' -or $context.Tenant.Id -ne $tenant) {
            return [pscustomobject]@{ TenantId = $tenant; WorkspaceId = ''; WorkspaceReason = 'Azure is not connected to this tenant. Connect Azure, or set CAInventory.WorkspaceId.' }
        }
        # Keyed on the subscription too: with several workspaces the selected subscription decides, so
        # Set-AzContext must take effect in the same session. A failed lookup is not kept, so it is tried again.
        $key = "$tenant|$([string]$context.Subscription.Id)"
        if (-not $script:CAInvFoundWorkspace.ContainsKey($key)) {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $found = try { [string](Find-CAInvLogAnalyticsWorkspace) } catch { $reason = $_.Exception.Message; Write-Verbose $reason; '' }
            Write-CAInvTrace "workspace lookup $(if ($found) { 'found' } else { "failed error=$reason" }) seconds=$(Format-CAInvTraceSecond $watch)"
            if ($found) { $script:CAInvFoundWorkspace[$key] = $found }
        }
        $workspace = [string]$script:CAInvFoundWorkspace[$key]
    }
    [pscustomobject]@{ TenantId = $tenant; WorkspaceId = $workspace; WorkspaceReason = $reason }
}
