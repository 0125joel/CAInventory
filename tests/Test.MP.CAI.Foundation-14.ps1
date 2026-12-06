function Test-MpCaiFoundation14 {
    [MaesterTest(Id='MP.CAI.Foundation-14',Title='CA app exclusion without an owner (full cross-check)',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $organizations = @(Read-CaiGraph -Uri 'organization?$select=id' -ApiVersion v1.0)
        if ($organizations.Count -ne 1) { throw 'Tenant identity unavailable.' }
        $appIds = @(@(foreach ($policy in $policies) {
            Get-CaiProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()
        }) | Where-Object { $_ -and $_ -ne 'Office365' } | Select-Object -Unique)
        $evidence = @(foreach ($appId in $appIds) {
            $safeId = ([string]$appId).Replace("'", "''")
            $principals = @(Read-CaiGraph -Uri "servicePrincipals?`$filter=appId eq '$safeId'&`$select=id,appId,displayName,appOwnerOrganizationId" -ApiVersion v1.0)
            if ($principals.Count -ne 1) { throw "Excluded app $appId did not resolve uniquely." }
            $sp = $principals[0]
            $foreign = $sp.appOwnerOrganizationId -and $sp.appOwnerOrganizationId -ne $organizations[0].id
            $owners = @(if (-not $foreign) { Read-CaiGraph -Uri "servicePrincipals/$($sp.id)/owners?`$select=id" -ApiVersion v1.0 })
            [pscustomobject]@{ AppId=$appId; Name=$sp.displayName; Foreign=[bool]$foreign; OwnerCount=$owners.Count }
        })
        $gaps = @($evidence | Where-Object { -not $_.Foreign -and $_.OwnerCount -eq 0 })
        Complete-CaiTest -Passed ($gaps.Count -eq 0) -Summary "$($gaps.Count) locally managed excluded apps have no service-principal owner. Foreign-owned apps are explicitly not applicable to local ownership." -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Excluded-app ownership could not be fully checked: $($_.Exception.Message)" }
}
