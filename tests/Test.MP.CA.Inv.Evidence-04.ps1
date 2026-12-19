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
        $destinations = @{}
        $gone = [System.Collections.Generic.List[string]]::new()
        $unread = [System.Collections.Generic.List[string]]::new()
        # One ARM read per destination. Gone: ARM says it does not exist. Unread: it could not be read.
        function Test-Evidence04Destination([string]$Id, [string]$Pattern, [string]$ApiVersion) {
            if ($destinations.ContainsKey($Id)) { return $destinations[$Id] }
            $destinations[$Id] = try {
                if ($Id -notmatch $Pattern) {
                    $failure = [System.InvalidOperationException]::new("Invalid destination resource ID '$Id'.")
                    $failure.Data['CAInvRead'] = $true
                    throw $failure
                }
                $version = $ApiVersion
                if (-not $version) {
                    # A partner resource has its own provider; ask ARM which API versions that resource type has.
                    $parts = $Id -split '/'
                    $provider = Read-CAInvArm -Path "/subscriptions/$($parts[2])/providers/$($parts[6])" -ApiVersion '2021-04-01'
                    $type = @(Get-CAInvProperty $provider 'resourceTypes' @() | Where-Object { [string]$_.resourceType -eq $parts[7] })
                    $versions = @($type | ForEach-Object { @($_.apiVersions) } | Where-Object { $_ -notlike '*preview*' } | Sort-Object -Descending)
                    if ($versions.Count -eq 0) {
                        $failure = [System.InvalidOperationException]::new("ARM returned no API version for '$($parts[6])/$($parts[7])'.")
                        $failure.Data['CAInvRead'] = $true
                        throw $failure
                    }
                    $version = [string]$versions[0]
                }
                $null = Read-CAInvArm -Path $Id -ApiVersion $version
                'Exists'
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                if ($_.Exception.Data['CAInvArmGone'] -eq $true) { 'Gone' } else { $unread.Add($_.Exception.Message); 'Unread' }
            }
            $destinations[$Id]
        }
        $evidence = @(foreach ($setting in $settings) {
            $name = [string](Get-CAInvProperty $setting 'name' 'Diagnostic setting')
            $sent = [System.Collections.Generic.List[string]]::new()
            $unsure = [System.Collections.Generic.List[string]]::new()
            # Property, kind label, resource ID pattern, API version (empty: discover), index of the name in the ID.
            $checks = @(
                @('properties.workspaceId', 'workspace', '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$', '2023-09-01', -1),
                @('properties.storageAccountId', 'storage account', '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Storage/storageAccounts/[^/]+$', '2023-05-01', -1),
                @('properties.eventHubAuthorizationRuleId', 'event hub authorization rule', '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.EventHub/namespaces/[^/]+/authorizationRules/[^/]+$', '2024-01-01', -3),
                @('properties.marketplacePartnerId', 'partner solution', '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/[^/]+/[^/]+/[^/]+$', '', -1)
            )
            foreach ($check in $checks) {
                $id = [string](Get-CAInvProperty $setting $check[0] '')
                if (-not $id) { continue }
                $label = "$($check[1]) $(($id -split '/')[$check[4]])"
                $pattern = [string]$check[2]
                $api = [string]$check[3]
                $state = Test-Evidence04Destination -Id $id -Pattern $pattern -ApiVersion $api
                if ($state -eq 'Exists') { $sent.Add($label) }
                elseif ($state -eq 'Gone') { if (-not $gone.Contains($label)) { $gone.Add($label) } }
                else { $unsure.Add($label) }
            }
            $categories = @(@(Get-CAInvProperty $setting 'properties.logs' @()) | Where-Object { $_.enabled -eq $true } | ForEach-Object { if ([string](Get-CAInvProperty $_ 'categoryGroup' '') -eq 'allLogs') { $required } else { [string]$_.category } } | Where-Object { $_ } | Select-Object -Unique)
            [pscustomobject]@{ Setting = $name; Categories = $categories; Destinations = $sent.ToArray(); NotChecked = $unsure.ToArray(); Workspace = [string](Get-CAInvProperty $setting 'properties.workspaceId' '') }
        })
        $rows = @(foreach ($category in $required) {
            $senders = @($evidence | Where-Object { $category -in $_.Categories })
            $to = @($senders | ForEach-Object { $_.Destinations } | Select-Object -Unique)
            $maybe = @($senders | ForEach-Object { $_.NotChecked } | Select-Object -Unique)
            [pscustomobject]@{ Category = $category; 'Sent to' = $(if ($to.Count -gt 0) { $to } elseif ($maybe.Count -gt 0) { "$($maybe -join ', ') (could not be checked)" } else { 'Nowhere' }) }
        })
        $missing = @($rows | Where-Object 'Sent to' -eq 'Nowhere' | ForEach-Object Category)
        $goneText = if ($gone.Count -gt 0) { "$(Format-CAInvCount $gone.Count 'destination') that a diagnostic setting sends logs to no longer $(if ($gone.Count -eq 1) { 'exists' } else { 'exist' }): $($gone -join ', ')." } else { '' }
        if ($gone.Count -gt 0 -or $missing.Count -gt 0) {
            $parts = @(
                if ($goneText) { $goneText }
                if ($missing.Count -gt 0) { "$($missing.Count) of $($required.Count) Entra log categories $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) sent nowhere: $($missing -join ', ')." }
            )
            return Complete-CAInvTest -Passed $false -Summary "$($parts -join ' ')$(Format-CAInvUnreadNote -Reasons $unread -Singular 'destination')" -Table $rows -Expected $expected -Evidence $evidence
        }
        if (@($rows | Where-Object 'Sent to' -like '*(could not be checked)').Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Destination not read' -Summary "Not every destination could be checked in Azure Resource Manager, so it is not established that every Entra log category reaches a destination that exists: $($unread[0])" -Table $rows
        }
        Complete-CAInvTest -Passed $true -Summary "All $($required.Count) Entra log categories are sent to at least one destination.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'destination')" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Entra diagnostic settings could not be completely assessed: $($_.Exception.Message)" }
}
