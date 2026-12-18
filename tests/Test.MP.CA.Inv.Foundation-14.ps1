function Test-MpCAInvFoundation14 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-14',Title='CA app exclusion without an owner (full cross-check)',Product='entra',Feature='applications',Area='identity-lifecycle',ResourceType='ServicePrincipal',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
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
        $absentNote = if ($absent.Count -gt 0) { " $(Format-CAInvCount $absent.Count 'excluded application does' 'excluded applications do') not exist in this tenant: $($absent -join ', ')." } else { '' }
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
        if ($gaps.Count -gt 0) {
            $rows = @($gaps | Sort-Object Name | ForEach-Object { ConvertTo-AppRow $policies $_ })
            $affected = @($gaps | ForEach-Object { Get-ExcludingPolicy $policies $_.AppId } | Sort-Object id -Unique)
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'application') excluded from Conditional Access and managed in your tenant $(if ($gaps.Count -eq 1) { 'has' } else { 'have' }) no owner, so nobody is accountable for the exclusion.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'excluded application' -Plural 'excluded applications')$absentNote" -Table $rows -Expected 'Every locally managed app that a policy excludes has an owner. Assign an owner, or remove the exclusion.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $gaps
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(if ($absent.Count -gt 0) { 'No application that exists in this tenant' } else { 'No application' }) is excluded from Conditional Access, so there are no owners to check.$absentNote"
        }
        $rows = @($evidence | Sort-Object Name | ForEach-Object { ConvertTo-AppRow $policies $_ })
        if ($local.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'excluded application') $(if ($evidence.Count -eq 1) { 'is' } else { 'are' }) managed by another tenant, so there are no local owners to check.$absentNote" -Table $rows -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "$(if ($local.Count -eq 1) { 'The' } else { 'All' }) $(Format-CAInvCount $local.Count 'locally managed application') excluded from Conditional Access $(if ($local.Count -eq 1) { 'has' } else { 'have' }) an owner. $(Format-CAInvCount ($evidence.Count - $local.Count) 'excluded application') $(if (($evidence.Count - $local.Count) -eq 1) { 'is' } else { 'are' }) managed by another tenant and not checked.$absentNote" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Excluded-app ownership could not be fully checked: $($_.Exception.Message)" }
}
