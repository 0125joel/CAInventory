function Test-MpCAInvFoundation14 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-14',Title='Every app excluded from CA has an owner',Product='entra',Feature='applications',Area='identity-lifecycle',ResourceType='ServicePrincipal',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # A policy that is off leaves nothing out. One in report-only will, once it is on.
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object { $_.state -ne 'disabled' })
        $organizations = @(Read-CAInvGraph -Uri 'organization?$select=id' -ApiVersion v1.0)
        if ($organizations.Count -ne 1) { throw 'Tenant identity unavailable.' }
        # Only an appId can be looked up. A keyword such as Office365 or MicrosoftAdminPortals is Microsoft's own.
        $appIds = @(@(foreach ($policy in $policies) {
            Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()
        }) | Where-Object { $_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | Select-Object -Unique)
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $absent = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($appId in $appIds) {
            try {
                $safeId = ([string]$appId).Replace("'", "''")
                $principals = @(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$safeId'&`$select=id,appId,displayName,appOwnerOrganizationId" -ApiVersion v1.0)
                # Without a service principal nobody in this tenant can sign in to the app, so there is no owner to ask for.
                if ($principals.Count -eq 0) { $absent.Add([string]$appId); continue }
                if ($principals.Count -ne 1) { throw "Excluded app $appId did not resolve uniquely." }
                $sp = $principals[0]
                $foreign = $sp.appOwnerOrganizationId -and $sp.appOwnerOrganizationId -ne $organizations[0].id
                $owners = @(if (-not $foreign) { Read-CAInvGraph -Uri "servicePrincipals/$($sp.id)/owners?`$select=id" -ApiVersion v1.0 })
                [pscustomobject]@{ AppId=$appId; Name=$sp.displayName; Foreign=[bool]$foreign; OwnerCount=$owners.Count }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $absentNote = if ($absent.Count -gt 0) { "$(Format-CAInvCount $absent.Count 'excluded application does' 'excluded applications do') not exist in this tenant: $($absent -join ', ')." } else { '' }
        $gaps = @($evidence | Where-Object { -not $_.Foreign -and $_.OwnerCount -eq 0 })
        $local = @($evidence | Where-Object { -not $_.Foreign })
        # The policies that exclude an app, by name, so the reader knows where the exclusion sits.
        function Get-ExcludingPolicy($Policies, $AppId) {
            @($Policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @()) -contains $AppId })
        }
        function ConvertTo-AppRow($Policies, $Entry) {
            [pscustomobject]@{
                Application = $Entry.Name
                'Excluded from' = (@(Get-ExcludingPolicy $Policies $Entry.AppId | ForEach-Object { $_.displayName } | Sort-Object) -join ', ')
                'Managed by' = if ($Entry.Foreign) { 'Another tenant (not checked)' } else { 'This tenant' }
                Owners = if ($Entry.Foreign) { '' } else { $Entry.OwnerCount }
            }
        }
        $facts = [ordered]@{}
        # A policy does not say which apps its filter leaves out, or which agents the tenant has, so their owners are not known here.
        $filters = @($policies | Where-Object { Test-CAInvPolicyFiltersAppsOut $_ } | ForEach-Object { [string]$_.displayName } | Sort-Object)
        $agents = @(Get-ExcludingPolicy $policies 'AllAgentIdResources' | ForEach-Object { [string]$_.displayName } | Sort-Object)
        $openNote = @(
            if ($filters.Count -gt 0) { "The apps that the application filter of $(Format-CAInvFixName $filters) leaves out." }
            if ($agents.Count -gt 0) { "The agents of your tenant, which $(Format-CAInvFixName $agents) $(if ($agents.Count -eq 1) { 'leaves' } else { 'leave' }) out as a group." }
        ) -join ' '
        $own = @('Office365', 'MicrosoftAdminPortals' | Where-Object { @(Get-ExcludingPolicy $policies $_).Count -gt 0 } | ForEach-Object { [string](Read-CAInvApplicationGroup)[$_].name })
        if ($own.Count -gt 0) { $facts['Groups of apps'] = "$($own -join ', ') $(if ($own.Count -eq 1) { 'is' } else { 'are' }) excluded too. The apps are Microsoft's own, so there is no owner to check." }
        if ($absentNote) { $facts['Not in this tenant'] = $absentNote }
        $raw = @([pscustomobject]@{ applications = $evidence; notInTenant = @($absent); policies = @(Get-CAInvPolicyEvidence $policies) })
        if ($gaps.Count -gt 0) {
            $rows = @($gaps | Sort-Object Name | ForEach-Object { ConvertTo-AppRow $policies $_ })
            $affected = @($gaps | ForEach-Object { Get-ExcludingPolicy $policies $_.AppId } | Sort-Object id -Unique)
            $unreadNote = Format-CAInvUnreadNote -Reasons $unread -Singular 'excluded application' -Plural 'excluded applications'
            $notChecked = @($unreadNote, $openNote | Where-Object { $_ } | ForEach-Object { $_.Trim() }) -join ' '
            if ($notChecked) { $facts['Not checked'] = $notChecked }
            $names = Format-CAInvFixName @($gaps | Sort-Object Name | ForEach-Object Name)
            $fix = Format-CAInvFix -Goal "give $names an owner, or remove the exclusion." -Steps @(
                "Go to **Entra ID** > **Enterprise apps** > **All applications** and open $names."
                'Select **Owners** > **Add** and choose someone who can decide whether the exclusion is still needed. Microsoft advises at least two.'
                "Is the exclusion no longer needed? Remove the app from $(Format-CAInvFixName @($affected | ForEach-Object displayName)) under **Target resources** > **Exclude**."
            ) -WatchOut 'Add the owner to the enterprise app: an owner of only the app registration does not count.' -Link ([ordered]@{ 'Assign enterprise application owners' = 'https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-app-owners' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'excluded application') managed in your tenant $(if ($gaps.Count -eq 1) { 'has' } else { 'have' }) no owner." -Table $rows -Fact $facts -Expected 'Every locally managed app that a policy excludes has an owner.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($openNote) {
            $fix = Format-CAInvFix -Goal 'know who owns every app that a policy leaves out.' -Steps @(
                if ($filters.Count -gt 0) {
                    "Go to **Entra ID** > **Conditional Access** > **Policies**, open $(Format-CAInvFixName $filters) and look at the filter under **Target resources** > **Exclude**."
                    'Go to **Entra ID** > **Enterprise apps** and find the apps with the custom security attributes of that rule.'
                }
                if ($agents.Count -gt 0) { 'Go to **Entra ID** > **Agent ID** and look at the agents of your tenant.' }
                'Check that each of them has an owner who can decide whether the exclusion is still needed.'
            ) -WatchOut 'This check stays Skipped after that, because the policies do not say which apps they leave out.' -Link $(if ($filters.Count -gt 0) { [ordered]@{ 'Filter for applications' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-filter-for-applications' } } else { [ordered]@{ 'Conditional Access for agents' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id' } })
            $shown = @($evidence | Sort-Object Name | ForEach-Object { ConvertTo-AppRow $policies $_ })
            return Complete-CAInvTest -Skipped -SkipReason 'Which apps are left out is not known' -Summary "Not measured: $(Format-CAInvCount @(@($filters) + @($agents) | Select-Object -Unique).Count 'policy leaves' 'policies leave') apps out $(if ($agents.Count -eq 0) { 'with an application filter' } else { 'without naming them' }), and which apps those are is not known here." -Table $shown -Fact ($facts + [ordered]@{ 'Not checked' = $openNote }) -Evidence $raw -Fix $fix
        }
        if ($evidence.Count -eq 0) {
            if ($absent.Count -eq 0 -and $own.Count -eq 0) {
                # V9 (26 December 2026): no application is excluded at all, so nothing was measured: Skipped, not Passed.
                return Complete-CAInvTest -Skipped -SkipReason 'No application is excluded' -Summary "$(if ($absent.Count -gt 0) { 'No application that exists in this tenant' } elseif ($own.Count -gt 0) { 'No single application' } else { 'No application' }) is excluded from Conditional Access, so there are no owners to check." -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
            }
            return Complete-CAInvTest -Passed $true -Summary "$(if ($absent.Count -gt 0) { 'No application that exists in this tenant' } elseif ($own.Count -gt 0) { 'No single application' } else { 'No application' }) is excluded from Conditional Access, so there are no owners to check." -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        $rows = @($evidence | Sort-Object Name | ForEach-Object { ConvertTo-AppRow $policies $_ })
        if ($local.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'excluded application') $(if ($evidence.Count -eq 1) { 'is' } else { 'are' }) managed by another tenant, so there are no local owners to check." -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        $foreignCount = $evidence.Count - $local.Count
        if ($foreignCount -gt 0) { $facts['Not checked'] = "$(Format-CAInvCount $foreignCount 'excluded application') $(if ($foreignCount -eq 1) { 'is' } else { 'are' }) managed by another tenant." }
        Complete-CAInvTest -Passed $true -Summary "$(if ($local.Count -eq 1) { 'The' } else { 'All' }) $(Format-CAInvCount $local.Count 'locally managed application') excluded from Conditional Access $(if ($local.Count -eq 1) { 'has' } else { 'have' }) an owner." -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Excluded-app ownership could not be fully checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Organization.Read.All', 'Application.Read.All') }
}
