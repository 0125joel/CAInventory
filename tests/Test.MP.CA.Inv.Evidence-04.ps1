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
        # The categories Microsoft's Zero Trust Assessment asks for (test 21860), wherever they are sent.
        $required = @('AuditLogs', 'SignInLogs', 'NonInteractiveUserSignInLogs', 'ServicePrincipalSignInLogs', 'ManagedIdentitySignInLogs', 'ProvisioningLogs',
            'ADFSSignInLogs', 'RiskyUsers', 'UserRiskEvents', 'RiskyServicePrincipals', 'ServicePrincipalRiskEvents', 'NetworkAccessTrafficLogs',
            'RemoteNetworkHealthLogs', 'EnrichedOffice365AuditLogs', 'MicrosoftGraphActivityLogs')
        $expected = 'A diagnostic setting sends every Entra log category to a destination that exists: a Log Analytics workspace, a storage account, an event hub or a partner solution.'
        if ($settings.Count -eq 0) { return Complete-CAInvTest -Passed $false -Summary 'No Entra diagnostic settings exist, so sign-in and audit logs are only kept for the short period Entra itself holds them.' -Expected $expected }
        $workspaces = @{}
        $gone = [System.Collections.Generic.List[string]]::new()
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($setting in $settings) {
            $name = [string](Get-CAInvProperty $setting 'name' 'Diagnostic setting')
            $sent = [System.Collections.Generic.List[string]]::new()
            $unsure = [System.Collections.Generic.List[string]]::new()
            foreach ($kind in @(@('storageAccountId', 'storage account'), @('eventHubAuthorizationRuleId', 'event hub'), @('marketplacePartnerId', 'partner solution'))) {
                if (Get-CAInvProperty $setting "properties.$($kind[0])" '') { $sent.Add($kind[1]) }
            }
            $workspaceId = [string](Get-CAInvProperty $setting 'properties.workspaceId' '')
            if ($workspaceId) {
                $label = "workspace $(($workspaceId -split '/')[-1])"
                if (-not $workspaces.ContainsKey($workspaceId)) {
                    $workspaces[$workspaceId] = try {
                        if ($workspaceId -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$') { throw "Invalid Log Analytics workspace resource ID '$workspaceId'." }
                        $null = Read-CAInvArm -Path $workspaceId -ApiVersion '2023-09-01'
                        'Exists'
                    }
                    catch {
                        if (-not (Test-CAInvReadError $_)) { throw }
                        if ($_.Exception.Data['CAInvArmGone'] -eq $true) { $gone.Add($label); 'Gone' } else { $unread.Add($_.Exception.Message); 'Unread' }
                    }
                }
                if ($workspaces[$workspaceId] -eq 'Exists') { $sent.Add($label) }
                elseif ($workspaces[$workspaceId] -eq 'Unread') { $unsure.Add($label) }
            }
            $categories = @(@(Get-CAInvProperty $setting 'properties.logs' @()) | Where-Object { $_.enabled -eq $true } | ForEach-Object { if ([string](Get-CAInvProperty $_ 'categoryGroup' '') -eq 'allLogs') { $required } else { [string]$_.category } } | Where-Object { $_ } | Select-Object -Unique)
            [pscustomobject]@{ Setting = $name; Categories = $categories; Destinations = $sent.ToArray(); NotChecked = $unsure.ToArray(); Workspace = $workspaceId }
        })
        $rows = @(foreach ($category in $required) {
            $senders = @($evidence | Where-Object { $category -in $_.Categories })
            $to = @($senders | ForEach-Object { $_.Destinations } | Select-Object -Unique)
            $maybe = @($senders | ForEach-Object { $_.NotChecked } | Select-Object -Unique)
            [pscustomobject]@{ Category = $category; 'Sent to' = $(if ($to.Count -gt 0) { $to } elseif ($maybe.Count -gt 0) { "$($maybe -join ', ') (could not be checked)" } else { 'Nowhere' }) }
        })
        $missing = @($rows | Where-Object 'Sent to' -eq 'Nowhere' | ForEach-Object Category)
        $goneText = if ($gone.Count -gt 0) { "$(Format-CAInvCount $gone.Count 'workspace') that a diagnostic setting sends logs to no longer $(if ($gone.Count -eq 1) { 'exists' } else { 'exist' }): $(@($gone | ForEach-Object { $_ -replace '^workspace ', '' }) -join ', ')." } else { '' }
        if ($gone.Count -gt 0 -or $missing.Count -gt 0) {
            $parts = @(
                if ($goneText) { $goneText }
                if ($missing.Count -gt 0) { "$($missing.Count) of $($required.Count) Entra log categories $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) sent nowhere: $($missing -join ', ')." }
            )
            return Complete-CAInvTest -Passed $false -Summary "$($parts -join ' ')$(Format-CAInvUnreadNote -Reasons $unread -Singular 'workspace')" -Table $rows -Expected $expected -Evidence $evidence
        }
        if (@($rows | Where-Object 'Sent to' -like '*(could not be checked)').Count -gt 0) { throw $unread[0] }
        Complete-CAInvTest -Passed $true -Summary "All $($required.Count) Entra log categories are sent to at least one destination.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'workspace')" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Entra diagnostic settings could not be completely assessed: $($_.Exception.Message)" }
}
