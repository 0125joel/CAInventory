function Get-CAInvLogAnalyticsToken {
    $token = Get-AzAccessToken -ResourceUrl 'https://api.loganalytics.io/' -ErrorAction Stop
    if (-not $token.Token) { throw 'Azure returned no Log Analytics token.' }
    # Maester reads ExpiresOn as a DateTime; Az returns a DateTimeOffset.
    [pscustomobject]@{ Token = $token.Token; ExpiresOn = ([datetimeoffset]$token.ExpiresOn).UtcDateTime }
}

function Connect-CAInvLogAnalytics {
    <#
    .SYNOPSIS
    Connects the CA.Inv.LogAnalytics service with the current Az context.

    .DESCRIPTION
    TenantId and WorkspaceId come from -ServiceSetting, the MAESTER_CAI_LOGANALYTICS_* environment variables or
    Connections.CA.Inv.LogAnalytics in maester-config.json. When they are not given, the CAInventory.TenantId and
    CAInventory.WorkspaceId settings are used. A setting that disagrees with a given value is an error.
    #>
    [CmdletBinding()]
    param(
        [string] $TenantId,
        [string] $WorkspaceId
    )

    $context = Get-AzContext -ErrorAction Stop
    if (-not $context -or $context.Environment.Name -ne 'AzureCloud') {
        throw 'A commercial Azure connection is required for CA.Inv.LogAnalytics.'
    }
    $settingTenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    $settingWorkspace = [string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')
    if ($TenantId -and $settingTenant -and $TenantId -ne $settingTenant) {
        throw 'The TenantId of the connection and the CAInventory.TenantId setting differ.'
    }
    if ($WorkspaceId -and $settingWorkspace -and $WorkspaceId -ne $settingWorkspace) {
        throw 'The WorkspaceId of the connection and the CAInventory.WorkspaceId setting differ.'
    }
    $tenant = if ($TenantId) { $TenantId } else { $settingTenant }
    $workspace = if ($WorkspaceId) { $WorkspaceId } else { $settingWorkspace }
    if (-not $tenant -or $tenant -ne $context.Tenant.Id) {
        throw 'The tenant (TenantId or CAInventory.TenantId) must be set and match the connected Azure tenant.'
    }
    $workspaceGuid = [guid]::Empty
    if (-not [guid]::TryParse($workspace, [ref]$workspaceGuid) -or $workspaceGuid -eq [guid]::Empty) {
        throw 'The workspace (WorkspaceId or CAInventory.WorkspaceId) must be a Log Analytics workspace customer ID (GUID).'
    }
    $token = Get-CAInvLogAnalyticsToken
    Set-MtConnectionState -Service 'CA.Inv.LogAnalytics' -Value @{
        Token = $token.Token
        ExpiresOn = $token.ExpiresOn
        TenantId = $tenant
        WorkspaceId = $workspaceGuid.ToString()
    } -Tenant $tenant -Account $context.Account.Id
}

function Test-CAInvLogAnalyticsConnection {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $state = Get-MtConnectionState -Service 'CA.Inv.LogAnalytics'
    if (-not $state) { return $false }
    $context = Get-AzContext -ErrorAction Stop
    $target = Get-CAInvTarget
    return [bool]($context -and $context.Environment.Name -eq 'AzureCloud' -and
        $state.TenantId -eq $context.Tenant.Id -and $state.TenantId -eq $target.TenantId -and
        $state.WorkspaceId -eq $target.WorkspaceId -and [datetimeoffset]$state.ExpiresOn -gt [datetimeoffset]::UtcNow)
}

function Update-CAInvLogAnalyticsToken {
    <#
    .SYNOPSIS
    Gets a new Log Analytics token for the existing connection; Maester calls it shortly before the token expires.
    #>
    [CmdletBinding()]
    param()
    $state = Get-MtConnectionState -Service 'CA.Inv.LogAnalytics'
    if (-not $state) { throw 'CA.Inv.LogAnalytics is not connected; there is nothing to renew.' }
    $context = Get-AzContext -ErrorAction Stop
    if (-not $context -or $context.Environment.Name -ne 'AzureCloud' -or $context.Tenant.Id -ne $state.TenantId) {
        throw 'The Azure context no longer matches the CA.Inv.LogAnalytics connection; connect again.'
    }
    $token = Get-CAInvLogAnalyticsToken
    Set-MtConnectionState -Service 'CA.Inv.LogAnalytics' -Value @{
        Token = $token.Token
        ExpiresOn = $token.ExpiresOn
        TenantId = $state.TenantId
        WorkspaceId = $state.WorkspaceId
    } -Tenant $state.TenantId -Account $context.Account.Id
}

function Disconnect-CAInvLogAnalytics {
    [CmdletBinding()]
    param()
    Clear-MtConnectionState -Service 'CA.Inv.LogAnalytics'
}
