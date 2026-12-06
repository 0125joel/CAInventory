function Test-MpCaiCondition02 {
    [MaesterTest(Id='MP.CAI.Condition-02',Title='Geographic access restriction',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CaiGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $references = @(foreach ($policy in $policies) {
            @(Get-CaiProperty $policy 'conditions.locations.includeLocations' @())
            @(Get-CaiProperty $policy 'conditions.locations.excludeLocations' @())
        })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        $countries = @($locations | Where-Object {
            (Get-CaiProperty $_ '@odata.type' '') -match 'countryNamedLocation' -and $_.id -in $references
        })
        if ($countries.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No country-based named location is referenced by a CA policy.'
        }
        Complete-CaiTest -Passed $true -Summary "$($countries.Count) country-based locations are referenced by CA policies in any state. This does not establish geographic blocking or effective scope." -Evidence $countries
    }
    catch { Complete-CaiTest -Investigate -Summary "Geographic references could not be assessed: $($_.Exception.Message)" }
}
