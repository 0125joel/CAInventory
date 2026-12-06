function Test-MpCAInvCondition01 {
    [MaesterTest(Id='MP.CA.Inv.Condition-01',Title='Named locations',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        if ($locations.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No named locations exist; no location references can be assessed.'
        }
        $references = @(foreach ($policy in $policies) {
            @(Get-CAInvProperty $policy 'conditions.locations.includeLocations' @())
            @(Get-CAInvProperty $policy 'conditions.locations.excludeLocations' @())
        })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        $unreferenced = @($locations | Where-Object { $_.id -notin $references })
        Complete-CAInvTest -Passed ($unreferenced.Count -eq 0) `
            -Summary "$($unreferenced.Count) of $($locations.Count) named locations are not referenced by any policy; all policy states are included." `
            -Evidence $unreferenced
    }
    catch { Complete-CAInvTest -Investigate -Summary "Named locations could not be assessed: $($_.Exception.Message)" }
}
