function Test-MpCAInvCondition02 {
    [MaesterTest(Id='MP.CA.Inv.Condition-02',Title='Geographic access restriction',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-by-location',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        function Get-LocationReference($Policy) {
            @(Get-CAInvProperty $Policy 'conditions.locations.includeLocations' @()) +
                @(Get-CAInvProperty $Policy 'conditions.locations.excludeLocations' @())
        }
        $references = @($policies | ForEach-Object { Get-LocationReference $_ })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        $allCountry = @($locations | Where-Object { (Get-CAInvProperty $_ '@odata.type' '') -match 'countryNamedLocation' })
        $countries = @($allCountry | Where-Object { $_.id -in $references })
        function Get-CountryRow($Location, [bool] $WithPolicies) {
            $codes = @(Get-CAInvProperty $Location 'countriesAndRegions' @())
            $list = if ($codes.Count -le 10) { $codes -join ', ' } else { (@($codes | Select-Object -First 10) -join ', ') + " and $($codes.Count - 10) more" }
            $row = [ordered]@{
                Location = [string]$Location.displayName
                Countries = $list
                'Unknown countries' = [bool](Get-CAInvProperty $Location 'includeUnknownCountriesAndRegions' $false)
            }
            if ($WithPolicies) {
                $names = @($policies | Where-Object { $Location.id -in @(Get-LocationReference $_) } | ForEach-Object { [string]$_.displayName })
                $row['Used by'] = $names -join ', '
            }
            [pscustomobject]$row
        }
        if ($countries.Count -eq 0) {
            $unused = @($allCountry | ForEach-Object { Get-CountryRow $_ $false })
            return Complete-CAInvTest -Investigate -Summary 'No policy uses a country-based named location, so access is not restricted by country.' -Table $unused -Expected 'If you want to restrict access by country, a policy includes or excludes a country-based named location.'
        }
        $rows = @($countries | ForEach-Object { Get-CountryRow $_ $true })
        $proof = @($policies | Where-Object { @(Get-LocationReference $_ | Where-Object { $_ -in @($countries.id) }).Count -gt 0 })
        $summary = "$(Format-CAInvCount $countries.Count 'country-based location') $(if ($countries.Count -eq 1) { 'is' } else { 'are' }) used by Conditional Access policies. Check that those policies block or allow the countries you want."
        Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -AffectedObjects $proof -AffectedObjectType ConditionalAccess -Evidence $countries
    }
    catch { Complete-CAInvTest -Investigate -Summary "Geographic references could not be assessed: $($_.Exception.Message)" }
}
