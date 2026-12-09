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
        if ($settings.Count -eq 0) { return Complete-CAInvTest -Passed $false -Summary 'No Entra diagnostic settings exist, so sign-in and audit logs are only kept for the short period Entra itself holds them.' -Expected 'A diagnostic setting sends the Entra sign-in and audit logs to a Log Analytics workspace.' }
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
        if ($settingsByWorkspace.Count -eq 0) { return Complete-CAInvTest -Investigate -Summary 'Diagnostic settings exist, but none sends logs to a Log Analytics workspace.' -Expected 'A diagnostic setting sends the Entra sign-in and audit logs to a Log Analytics workspace.' }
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
        $selectedBy = $null
        if ($workspaces.Count -gt 1) {
            # The workspace the other checks read: CAInventory.WorkspaceId, or the one in the selected subscription.
            $chosenId = [string](Get-CAInvTarget -ResolveWorkspace).WorkspaceId
            $match = @($workspaces | Where-Object { $chosenId -and [string]$_.CustomerId -eq $chosenId })
            if ($match.Count -eq 1) {
                $receiveBoth = @($workspaces | Where-Object { 'SignInLogs' -in @($_.EnabledCategories) -and 'NonInteractiveUserSignInLogs' -in @($_.EnabledCategories) })
                $connection = Get-MtConnectionState -Service 'CA.Inv.LogAnalytics'
                $selectedBy = if ([string](Get-MtSetting -Name 'CAInventory.WorkspaceId' -Default '')) { 'CAInventory.WorkspaceId names it' }
                    elseif ($connection -and [string]$connection.WorkspaceId) { 'the CA.Inv.LogAnalytics connection names it' }
                    elseif ($receiveBoth.Count -eq 1) { 'it is the only one that receives both sign-in logs' }
                    else { 'it is in the subscription selected in Azure' }
                $workspaces = @($match[0]) + @($workspaces | Where-Object { $_ -ne $match[0] })
            }
        }
        if ($workspaces.Count -gt 1 -and -not $selectedBy) {
            $multiRows = @($workspaces | ForEach-Object {
                [pscustomobject]@{ Workspace = ([string]$_.WorkspaceResourceId -split '/')[-1]; 'Sign-in log retention' = "$($_.EffectiveSignInRetentionDays) days"; 'SignInLogs sent' = ('SignInLogs' -in @($_.EnabledCategories)) }
            })
            return Complete-CAInvTest -Investigate -Summary "$($workspaces.Count) diagnostic workspaces receive Entra logs, and this check does not choose between them." -Table $multiRows -Expected 'One diagnostic workspace receives the Entra sign-in logs, or the selected subscription or CAInventory.WorkspaceId names the one to use.' -Evidence $workspaces
        }
        $one = $workspaces[0]
        $desired = 90
        try { $desired = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90) } catch { $desired = 90 }
        $name = ([string]$one.WorkspaceResourceId -split '/')[-1]
        $hasSignIn = 'SignInLogs' -in @($one.EnabledCategories)
        $rows = @(
            [pscustomobject]@{ Setting = 'Workspace'; Value = $name; Wanted = 'One workspace receives the Entra logs' }
            [pscustomobject]@{ Setting = 'Sign-in log retention'; Value = "$($one.EffectiveSignInRetentionDays) days ($($one.RetentionSource))"; Wanted = "At least $desired days (your lookback)" }
            [pscustomobject]@{ Setting = 'SignInLogs sent to the workspace'; Value = $hasSignIn; Wanted = 'Yes (Evidence-06 checks this)' }
        )
        $summary = "Entra logs go to the Log Analytics workspace $name, which keeps sign-in logs for $($one.EffectiveSignInRetentionDays) days."
        if ($selectedBy) {
            $rows[0].Value = "$name (chosen because $selectedBy; $($workspaces.Count) workspaces receive Entra logs)"
            $summary = "$($workspaces.Count) workspaces receive Entra logs; the pack reads $name, because $selectedBy. It keeps sign-in logs for $($one.EffectiveSignInRetentionDays) days."
        }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -Evidence $workspaces
    }
    catch { Complete-CAInvTest -Investigate -Summary "Entra diagnostic settings could not be completely assessed: $($_.Exception.Message)" }
}
