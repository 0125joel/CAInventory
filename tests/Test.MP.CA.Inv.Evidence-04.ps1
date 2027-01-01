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
        $expected = "Diagnostic settings send each of the $($required.Count) log categories of Zero Trust 21860 to a destination that exists, such as a Log Analytics workspace, storage account or event hub."
        $link = [ordered]@{ 'Configure diagnostic settings' = 'https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings' }
        $open = 'Go to **Entra ID** > **Monitoring & health** > **Diagnostic settings**'
        $cost = 'Storing logs costs money. Non-interactive sign-ins and Microsoft Graph activity logs are usually the largest.'
        if ($settings.Count -eq 0) {
            $fix = Format-CAInvFix -Goal 'send every Entra log category to a destination you keep.' -Steps @(
                "$open and select **Add diagnostic setting**."
                'Select all log categories and a destination, such as a Log Analytics workspace, and save.'
            ) -WatchOut $cost -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No Entra diagnostic settings exist, so logs are only kept for the short time Entra holds them.' -Fact ([ordered]@{ 'Diagnostic settings' = 'None exist.' }) -Expected $expected -Evidence ([pscustomobject]@{ DiagnosticSettings = @() }) -Fix $fix
        }
        $destinations = @{}
        $gone = [System.Collections.Generic.List[string]]::new()
        $goneSettings = [System.Collections.Generic.List[string]]::new()
        $unread = [ordered]@{}
        # One ARM read per destination. Gone: ARM says it does not exist. Unread: it could not be read.
        function Test-Evidence04Destination([string]$Id, [string]$Label, [string]$Pattern, [string]$ApiVersion) {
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
                if ($_.Exception.Data['CAInvArmGone'] -eq $true) { 'Gone' } else { $unread[$Id] = [pscustomobject]@{ Destination = $Id; Label = $Label; Error = $_.Exception.Message }; 'Unread' }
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
                $state = Test-Evidence04Destination -Id $id -Label $label -Pattern $pattern -ApiVersion $api
                if ($state -eq 'Exists') { $sent.Add($label) }
                elseif ($state -eq 'Gone') { $gone.Add("Diagnostic setting '$name' sends logs to $label, which no longer exists."); $goneSettings.Add($name) }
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
        $raw = [pscustomobject]@{ DiagnosticSettings = $settings; Destinations = $evidence; NotChecked = @($unread.Values) }
        # Every destination that could not be read is named with its own reason; the raw data holds the full errors.
        $unreadNote = if ($unread.Count -gt 0) {
            $named = @($unread.Values | ForEach-Object { "$($_.Label) ($(if ($_.Error -match 'HTTP \d+') { $Matches[0] } else { $_.Error.TrimEnd('.') }))" })
            "$(Format-CAInvCount $unread.Count 'destination') could not be checked: $($named -join ', ')."
        } else { '' }
        if ($gone.Count -gt 0 -or $missing.Count -gt 0) {
            $parts = @(
                if ($gone.Count -gt 0) { "$(Format-CAInvCount $gone.Count 'log destination') no longer $(if ($gone.Count -eq 1) { 'exists' } else { 'exist' })." }
                if ($missing.Count -gt 0) { "$($missing.Count) of $($required.Count) Entra log categories $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) sent nowhere." }
            )
            $facts = [ordered]@{}
            if ($gone.Count -gt 0) { $facts['Gone destination'] = $gone -join ' ' }
            if ($unreadNote) { $facts['Not checked'] = $unreadNote }
            # A category that only a setting with a gone destination selects is fixed by the new destination.
            $unsent = @($required | Where-Object { $category = $_; @($evidence | Where-Object { $category -in $_.Categories }).Count -eq 0 })
            $steps = @(
                if ($gone.Count -gt 0) { "$open, edit $(Format-CAInvFixName @($goneSettings)) and choose a destination that exists." }
                if ($unsent.Count -gt 0) { "$open, edit a setting and select the categories that no setting sends yet: $(Format-CAInvFixName $unsent)." }
                'Run the test again.'
            )
            $notes = @(
                $cost
                if ($gone.Count -gt 0) { 'Logs sent to a destination that is gone are lost until you choose a new one.' }
            )
            $fix = Format-CAInvFix -Goal 'send every Entra log category to a destination that exists.' -Steps $steps -WatchOut $notes -Link $link
            return Complete-CAInvTest -Passed $false -Summary ($parts -join ' ') -Table $rows -Fact $facts -Expected $expected -Evidence $raw -Fix $fix
        }
        if (@($rows | Where-Object 'Sent to' -like '*(could not be checked)').Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'let the check read every destination.' -Steps @(
                'Give the account that runs Maester **Reader** on the resource group or subscription of each destination that the table marks as not checked.'
                'Run the test again.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary 'Not every destination could be checked, so it is not established that every log category in the table arrives.' -Table $rows -Fact ([ordered]@{ 'Not checked' = $unreadNote }) -Evidence $raw -Fix $fix
        }
        $facts = [ordered]@{}
        if ($unreadNote) { $facts['Not checked'] = $unreadNote }
        Complete-CAInvTest -Passed $true -Summary "All $($required.Count) log categories that Microsoft's Zero Trust Assessment asks for are sent to at least one destination." -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Entra diagnostic settings could not be completely assessed: $($_.Exception.Message)" -Fix (Format-CAInvFix -Goal 'let the check read the Entra diagnostic settings.' -Steps @(
        'Connect to Azure with `Connect-AzAccount` in the tenant of this run, with an account that may read the diagnostic settings.'
        'Give it **Reader** on the resource group or subscription of each destination.'
        'Run the test again.'
    )) }
}
