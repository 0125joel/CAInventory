function Test-MpCAInvEvidence04 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-04',Title='Diagnostic settings for Entra logs',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cisa-scuba:MS.AAD.4.1',Service='Azure',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $response = Read-CAInvArm -Path '/providers/microsoft.aadiam/diagnosticSettings' -ApiVersion '2017-04-01-preview'
        if (-not $response.PSObject.Properties['value'] -or $null -eq $response.value) {
            throw 'The diagnostic settings response has no value array.'
        }
        $settings = @($response.value)
        if ($settings.Count -eq 0) { return Complete-CAInvTest -Passed $false -Summary 'No Entra diagnostic settings were returned.' }
        $settingsByWorkspace = @{}
        foreach ($setting in $settings) {
            $workspaceId = Get-CAInvProperty $setting 'properties.workspaceId' ''
            if (-not $workspaceId) { continue }
            $key = [string]$workspaceId
            if (-not $settingsByWorkspace.ContainsKey($key)) {
                $settingsByWorkspace[$key] = [System.Collections.Generic.List[object]]::new()
            }
            $settingsByWorkspace[$key].Add($setting)
        }
        if ($settingsByWorkspace.Count -eq 0) { return Complete-CAInvTest -Investigate -Summary 'Diagnostic settings were returned, but none specifies a Log Analytics workspace.' }
        $ids = @($settingsByWorkspace.Keys | Sort-Object)
        $workspaces = @(foreach ($id in $ids) {
            if ($id -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$') {
                throw "Invalid Log Analytics workspace resource ID '$id'."
            }
            $workspace = Read-CAInvArm -Path $id -ApiVersion '2023-09-01'
            $retention = Get-CAInvProperty $workspace 'properties.retentionInDays'
            $customerId = Get-CAInvProperty $workspace 'properties.customerId'
            if (-not $customerId) { throw "Workspace '$id' has no readable customer ID." }
            $table = Read-CAInvArm -Path "$id/tables/SigninLogs" -ApiVersion '2022-10-01'
            $tableRetention = Get-CAInvProperty $table 'properties.retentionInDays'
            $retentionSource = 'SignInLogs table'
            if ($null -eq $tableRetention) {
                if ($null -eq $retention) { throw "Neither the SigninLogs table nor workspace '$id' has a readable retention." }
                $tableRetention = $retention
                $retentionSource = 'workspace default (table inherits)'
            }
            $totalRetention = Get-CAInvProperty $table 'properties.totalRetentionInDays'
            $categories = @($settingsByWorkspace[$id] |
                ForEach-Object { @(Get-CAInvProperty $_ 'properties.logs' @()) } |
                Where-Object { $_.enabled -eq $true } | ForEach-Object { $_.category } | Sort-Object -Unique)
            [pscustomobject]@{
                WorkspaceResourceId=$id; CustomerId=$customerId; DefaultRetentionDays=$retention
                EffectiveSignInRetentionDays=$tableRetention; RetentionSource=$retentionSource
                SignInTotalRetentionDays=$totalRetention
                EnabledCategories=$categories
            }
        })
        if ($workspaces.Count -gt 1) {
            return Complete-CAInvTest -Investigate -Summary 'Multiple diagnostic workspaces were found; no primary workspace was selected automatically.' -Evidence $workspaces
        }
        Complete-CAInvTest -Passed $true -Summary 'Inventoried a diagnostic workspace and configured retention. This does not prove complete log collection or that all retained data is queryable.' -Evidence $workspaces
    }
    catch { Complete-CAInvTest -Investigate -Summary "Entra diagnostic settings could not be completely assessed: $($_.Exception.Message)" }
}
