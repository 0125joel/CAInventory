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
                [pscustomobject]@{ Policy=$policy.displayName; PolicyId=$policy.id; State=$policy.state; AppId=$appId; Application=@($spCache[$appKey]) }
            }
        })
        if ($exclusions.Count -gt 0) {
            $rows = @($exclusions | Sort-Object { ($_.Application -join ', ') }, Policy | ForEach-Object {
                $name = ($_.Application -join ', ')
                [pscustomobject]@{
                    Application = if ($name) { $name } else { "Not found in this tenant ($($_.AppId))" }
                    'Excluded from policy' = $_.Policy
                    State = (Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $_.Policy; state = $_.State })).State
                }
            })
            $policyIds = @($exclusions | ForEach-Object { $_.PolicyId })
            $affected = @($policies | Where-Object { $_.id -in $policyIds })
            $appCount = @($exclusions | ForEach-Object { [string]$_.AppId } | Select-Object -Unique).Count
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $affected.Count 'policy' 'policies') $(if ($affected.Count -eq 1) { 'excludes' } else { 'exclude' }) $(Format-CAInvCount $appCount 'application'). Every excluded app is a gap in the policy and needs a deliberate reason." -Table $rows -Expected 'Each app exclusion is deliberate, and you know which other services depend on the excluded app. Remove exclusions you no longer need.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $exclusions
        }
        Complete-CAInvTest -Passed $true -Summary 'No policy excludes an application.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Application exclusion data unavailable: $($_.Exception.Message)" }
}
