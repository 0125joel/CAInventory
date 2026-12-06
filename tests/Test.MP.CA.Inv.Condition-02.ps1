function Test-MpCAInvCondition02 {
    [MaesterTest(Id='MP.CA.Inv.Condition-02',Title='Geographic access restriction',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $references = @(foreach ($policy in $policies) {
            @(Get-CAInvProperty $policy 'conditions.locations.includeLocations' @())
            @(Get-CAInvProperty $policy 'conditions.locations.excludeLocations' @())
        })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        $countries = @($locations | Where-Object {
            (Get-CAInvProperty $_ '@odata.type' '') -match 'countryNamedLocation' -and $_.id -in $references
        })
        if ($countries.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No country-based named location is referenced by a CA policy.'
        }
        Complete-CAInvTest -Passed $true -Summary "$($countries.Count) country-based locations are referenced by CA policies in any state. This does not establish geographic blocking or effective scope." -Evidence $countries
    }
    catch { Complete-CAInvTest -Investigate -Summary "Geographic references could not be assessed: $($_.Exception.Message)" }
}
