function Connect-CaiLogAnalytics {
    [CmdletBinding()]
    param()

    $context = Get-AzContext -ErrorAction Stop
    if (-not $context -or $context.Environment.Name -ne 'AzureCloud') {
        throw 'A commercial Azure connection is required for CAI.LogAnalytics.'
    }
    $tenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    if (-not $tenant -or $tenant -ne $context.Tenant.Id) {
        throw 'CAInventory.TenantId must match the connected Azure tenant.'
    }
    $workspace = [string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')
    $workspaceGuid = [guid]::Empty
    if (-not [guid]::TryParse($workspace, [ref]$workspaceGuid) -or $workspaceGuid -eq [guid]::Empty) {
        throw 'CAInventory.WorkspaceId must be a Log Analytics workspace customer ID (GUID).'
    }
    $token = Get-AzAccessToken -ResourceUrl 'https://api.loganalytics.io/' -ErrorAction Stop
    if (-not $token.Token) { throw 'Azure returned no Log Analytics token.' }
    Set-MtConnectionState -Service 'CAI.LogAnalytics' -Value @{
        Token = $token.Token
        ExpiresOn = $token.ExpiresOn
        TenantId = $tenant
        WorkspaceId = $workspaceGuid.ToString()
    } -Tenant $tenant -Account $context.Account.Id
}

function Test-CaiLogAnalyticsConnection {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $state = Get-MtConnectionState -Service 'CAI.LogAnalytics'
    if (-not $state) { return $false }
    $context = Get-AzContext -ErrorAction Stop
    $tenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    $workspace = [string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')
    return [bool]($context -and $context.Environment.Name -eq 'AzureCloud' -and
        $state.TenantId -eq $context.Tenant.Id -and $state.TenantId -eq $tenant -and
        $state.WorkspaceId -eq $workspace -and [datetimeoffset]$state.ExpiresOn -gt [datetimeoffset]::UtcNow)
}

function Disconnect-CaiLogAnalytics {
    [CmdletBinding()]
    param()
    Clear-MtConnectionState -Service 'CAI.LogAnalytics'
}
