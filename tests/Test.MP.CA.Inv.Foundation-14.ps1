function Test-MpCAInvFoundation14 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-14',Title='CA app exclusion without an owner (full cross-check)',Product='entra',Feature='applications',Area='identity-lifecycle',ResourceType='ServicePrincipal',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $organizations = @(Read-CAInvGraph -Uri 'organization?$select=id' -ApiVersion v1.0)
        if ($organizations.Count -ne 1) { throw 'Tenant identity unavailable.' }
        $appIds = @(@(foreach ($policy in $policies) {
            Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()
        }) | Where-Object { $_ -and $_ -ne 'Office365' } | Select-Object -Unique)
        $evidence = @(foreach ($appId in $appIds) {
            $safeId = ([string]$appId).Replace("'", "''")
            $principals = @(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$safeId'&`$select=id,appId,displayName,appOwnerOrganizationId" -ApiVersion v1.0)
            if ($principals.Count -ne 1) { throw "Excluded app $appId did not resolve uniquely." }
            $sp = $principals[0]
            $foreign = $sp.appOwnerOrganizationId -and $sp.appOwnerOrganizationId -ne $organizations[0].id
            $owners = @(if (-not $foreign) { Read-CAInvGraph -Uri "servicePrincipals/$($sp.id)/owners?`$select=id" -ApiVersion v1.0 })
            [pscustomobject]@{ AppId=$appId; Name=$sp.displayName; Foreign=[bool]$foreign; OwnerCount=$owners.Count }
        })
        $gaps = @($evidence | Where-Object { -not $_.Foreign -and $_.OwnerCount -eq 0 })
        Complete-CAInvTest -Passed ($gaps.Count -eq 0) -Summary "$($gaps.Count) locally managed excluded apps have no service-principal owner. Foreign-owned apps are explicitly not applicable to local ownership." -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Excluded-app ownership could not be fully checked: $($_.Exception.Message)" }
}
