function Test-MpCaiCondition01 {
    [MaesterTest(Id='MP.CAI.Condition-01',Title='Named locations',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CaiGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        if ($locations.Count -eq 0) {
            return Complete-CaiTest -Skipped -Summary 'No named locations exist; no location references can be assessed.'
        }
        $references = @(foreach ($policy in $policies) {
            @(Get-CaiProperty $policy 'conditions.locations.includeLocations' @())
            @(Get-CaiProperty $policy 'conditions.locations.excludeLocations' @())
        })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        $unreferenced = @($locations | Where-Object { $_.id -notin $references })
        Complete-CaiTest -Passed ($unreferenced.Count -eq 0) `
            -Summary "$($unreferenced.Count) of $($locations.Count) named locations are not referenced by any policy; all policy states are included." `
            -Evidence $unreferenced
    }
    catch { Complete-CaiTest -Investigate -Summary "Named locations could not be assessed: $($_.Exception.Message)" }
}
