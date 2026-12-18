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
        $locationById = @{}
        foreach ($location in $locations) { $locationById[[string]$location.id] = $location }
        function Get-LocationName([string] $Id) {
            if ($Id -eq 'AllTrusted') { return 'All trusted locations' }
            if ($locationById.ContainsKey($Id)) { return [string]$locationById[$Id].displayName }
            $Id
        }
        # An untrusted location is a country, or an IP range that is not marked as trusted.
        function Test-UntrustedLocation([string] $Id) {
            if (-not $locationById.ContainsKey($Id)) { return $false }
            $location = $locationById[$Id]
            if ((Get-CAInvProperty $location '@odata.type' '') -match 'countryNamedLocation') { return $true }
            (Get-CAInvProperty $location '@odata.type' '') -match 'ipNamedLocation' -and (Get-CAInvProperty $location 'isTrusted' $false) -ne $true
        }
        $candidates = @(foreach ($policy in $policies) {
            if (-not (Test-CAInvPolicyBlocks $policy)) { continue }
            if ('All' -notin @(Get-CAInvProperty $policy 'conditions.users.includeUsers' @())) { continue }
            if (-not (Test-CAInvPolicyIncludesApplication -Policy $policy -Application 'All')) { continue }
            if (@(Get-CAInvPolicyNarrowing -Policy $policy -Allow Locations).Count -gt 0) { continue }
            $included = @(Get-CAInvProperty $policy 'conditions.locations.includeLocations' @() | Where-Object { $_ })
            $excluded = @(Get-CAInvProperty $policy 'conditions.locations.excludeLocations' @() | Where-Object { $_ -and $_ -ne 'none' })
            $everywhere = $included -contains 'All' -and $excluded.Count -gt 0
            $named = @($included | Where-Object { $_ -notin @('All', 'AllTrusted') -and (Test-UntrustedLocation $_) })
            if ($everywhere -or $named.Count -gt 0) {
                $row = Get-CAInvPolicyRow -Policy $policy
                [pscustomobject]@{
                    Policy = $policy
                    State = $row.State
                    Row = [pscustomobject]@{
                        Policy = $row.Policy
                        Blocks = $(if ($everywhere) { 'Everywhere' } else { @($named | ForEach-Object { Get-LocationName $_ }) -join ', ' })
                        Except = @($excluded | ForEach-Object { Get-LocationName $_ }) -join ', '
                    }
                }
            }
        })
        $on = @($candidates | Where-Object { Test-CAInvPolicyEnabled $_.Policy })
        if ($on.Count -gt 0) {
            $summary = "$(Format-CAInvCount $on.Count 'policy' 'policies') that $(if ($on.Count -eq 1) { 'is' } else { 'are' }) on $(if ($on.Count -eq 1) { 'blocks' } else { 'block' }) sign-ins by location for all users and all resources.$(Get-CAInvExcludedApplicationNote -Policies @($on | ForEach-Object { $_.Policy }))"
            return Complete-CAInvTest -Passed $true -Summary $summary -Table @($on | ForEach-Object { $_.Row }) -AffectedObjects @($on | ForEach-Object { $_.Policy }) -AffectedObjectType ConditionalAccess -Evidence @($on | ForEach-Object { $_.Policy })
        }
        $off = @($candidates | Where-Object { -not (Test-CAInvPolicyEnabled $_.Policy) })
        $summary = 'No policy that is on blocks sign-ins from a country or another untrusted location for all users and all resources, so people can sign in from anywhere in the world.'
        if ($off.Count -gt 0) { $summary += " $(Format-CAInvCount $off.Count 'policy' 'policies') would do so but $(if ($off.Count -eq 1) { 'is' } else { 'are' }) not on." }
        # The first row sets the columns of the table, so policies and countries cannot share one.
        $rows = if ($off.Count -gt 0) { @($off | ForEach-Object { [pscustomobject]@{ Policy = $_.Row.Policy; State = $_.State; Blocks = $_.Row.Blocks; Except = $_.Row.Except } }) }
        else { @($allCountry | ForEach-Object { Get-CountryRow $_ $true }) }
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'At least one policy that is on blocks access from untrusted locations for all users and all resources (CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.15, Level 2). Exclude your trusted locations and your emergency accounts.' -Evidence $countries
    }
    catch { Complete-CAInvTest -Investigate -Summary "Geographic references could not be assessed: $($_.Exception.Message)" }
}
