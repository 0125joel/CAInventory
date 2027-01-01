function Get-CAInvLogAnalyticsToken {
    $token = Get-AzAccessToken -ResourceUrl 'https://api.loganalytics.io/' -ErrorAction Stop
    if (-not $token.Token) { throw 'Azure returned no Log Analytics token.' }
    # Maester reads ExpiresOn as a DateTime; Az returns a DateTimeOffset.
    [pscustomobject]@{ Token = $token.Token; ExpiresOn = ([datetimeoffset]$token.ExpiresOn).UtcDateTime }
}

function Find-CAInvLogAnalyticsWorkspace {
    <#
    .SYNOPSIS
    Returns the customer ID of the one workspace that receives interactive and noninteractive sign-in logs.

    .DESCRIPTION
    Reads the Entra diagnostic settings of the current Az context. When exactly one workspace receives both
    SignInLogs and NonInteractiveUserSignInLogs, that one is used. When several do, the one in the subscription
    selected in the Az context is used (Connect-AzAccount -Subscription or Set-AzContext). Without a match there, the
    only one that this account can read is used. The pack never picks between workspaces itself: when it can read
    several, the caller has to name one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $response = Invoke-AzRestMethod -Method GET -Path '/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview' -ErrorAction Stop
    if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
        throw "The Entra diagnostic settings could not be read (HTTP $($response.StatusCode)). Pass WorkspaceId to name the workspace."
    }
    $ids = @(@(foreach ($setting in @(($response.Content | ConvertFrom-Json -Depth 20).value)) {
        $workspaceId = [string]$setting.properties.workspaceId
        $enabled = @($setting.properties.logs | Where-Object { $_.enabled } | ForEach-Object { [string]$_.category })
        if ($workspaceId -and 'SignInLogs' -in $enabled -and 'NonInteractiveUserSignInLogs' -in $enabled) { $workspaceId }
    }) | Sort-Object -Unique)
    if ($ids.Count -eq 0) {
        throw 'No Entra diagnostic setting sends SignInLogs and NonInteractiveUserSignInLogs to a Log Analytics workspace. Configure one, or pass WorkspaceId.'
    }
    if ($ids.Count -gt 1) {
        $subscription = [string](Get-AzContext -ErrorAction Stop).Subscription.Id
        $inSubscription = @(if ($subscription) { $ids | Where-Object { ($_ -split '/')[2] -eq $subscription } })
        if ($inSubscription.Count -eq 0) {
            # Entra keeps naming a workspace that was deleted or whose subscription is gone. That is no second choice.
            $answers = @(foreach ($id in $ids) { [pscustomobject]@{ Id = $id; Status = [int](Invoke-AzRestMethod -Method GET -Path "${id}?api-version=2023-09-01" -ErrorAction Stop).StatusCode } })
            # An error that can pass says nothing about the workspace, so then the choice stays open.
            if (@($answers | Where-Object { $_.Status -ge 300 -and $_.Status -notin 401, 403, 404 }).Count -eq 0) {
                $inSubscription = @($answers | Where-Object { $_.Status -ge 200 -and $_.Status -lt 300 } | ForEach-Object Id)
            }
        }
        if ($inSubscription.Count -ne 1) {
            throw "Several workspaces receive sign-in logs ($(($ids | ForEach-Object { ($_ -split '/')[-1] }) -join ', ')). Select the subscription of one with Set-AzContext, or set CAInventory.WorkspaceId."
        }
        $ids = $inSubscription
    }
    $workspace = Invoke-AzRestMethod -Method GET -Path "$($ids[0])?api-version=2023-09-01" -ErrorAction Stop
    if ($workspace.StatusCode -eq 404) {
        throw "The Entra diagnostic settings send the sign-in logs to workspace '$(($ids[0] -split '/')[-1])', but Azure does not find it (HTTP 404): it was deleted or moved, or this account has no access to it."
    }
    $customerId = if ($workspace.StatusCode -ge 200 -and $workspace.StatusCode -lt 300) { [string]($workspace.Content | ConvertFrom-Json -Depth 20).properties.customerId }
    if (-not $customerId) { throw "Workspace '$(($ids[0] -split '/')[-1])' could not be read (HTTP $($workspace.StatusCode)). Pass WorkspaceId to name it." }
    return $customerId
}

function Connect-CAInvLogAnalytics {
    <#
    .SYNOPSIS
    Connects the CA.Inv.LogAnalytics service with the current Az context.

    .DESCRIPTION
    TenantId and WorkspaceId come from -ServiceSetting, the MAESTER_CA_INV_LOGANALYTICS_* environment variables or
    Connections.CA.Inv.LogAnalytics in maester-config.json. When they are not given, the CAInventory.TenantId and
    CAInventory.WorkspaceId settings are used. A setting that disagrees with a given value is an error.
    Without either, the tenant is the one of the Az context and the workspace is the one that receives the Entra
    sign-in logs (Find-CAInvLogAnalyticsWorkspace).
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
    $tenant = if ($TenantId) { $TenantId } elseif ($settingTenant) { $settingTenant } else { [string]$context.Tenant.Id }
    if ($tenant -ne $context.Tenant.Id) {
        throw 'The tenant (TenantId or CAInventory.TenantId) must match the connected Azure tenant.'
    }
    $workspace = if ($WorkspaceId) { $WorkspaceId } elseif ($settingWorkspace) { $settingWorkspace } else { Find-CAInvLogAnalyticsWorkspace }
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
