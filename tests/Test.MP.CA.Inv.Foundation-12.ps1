function Test-MpCAInvFoundation12 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-12',Title='App exclusion in a CA policy',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/service-dependencies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $spCache = @{}
        $exclusions = @(foreach ($policy in $policies) {
            foreach ($appId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @())) {
                if (-not $appId -or $appId -eq 'Office365') { continue }
                $appKey = [string]$appId
                if (-not $spCache.ContainsKey($appKey)) {
                    $safeId = $appKey.Replace("'", "''")
                    $sp = @(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$safeId'&`$select=id,appId,displayName" -ApiVersion v1.0)
                    $spCache[$appKey] = @($sp.displayName)
                }
                [pscustomobject]@{ Policy=$policy.displayName; State=$policy.state; AppId=$appId; Application=@($spCache[$appKey]) }
            }
        })
        if ($exclusions.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Review every app exclusion and its cross-service dependencies; app exclusion presence is not automatically a failure.' -Evidence $exclusions
        }
        Complete-CAInvTest -Passed $true -Summary 'No non-Office365 application exclusions found across the successfully read CA policy inventory.' -Evidence $policies
    }
    catch { Complete-CAInvTest -Investigate -Summary "Application exclusion data unavailable: $($_.Exception.Message)" }
}
