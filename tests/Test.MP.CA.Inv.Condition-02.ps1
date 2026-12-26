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
        function Get-CountryRow($Location) {
            $codes = @(Get-CAInvProperty $Location 'countriesAndRegions' @())
            $list = if ($codes.Count -le 10) { $codes -join ', ' } else { (@($codes | Select-Object -First 10) -join ', ') + " and $($codes.Count - 10) more" }
            $names = @($policies | Where-Object { $Location.id -in @(Get-LocationReference $_) } | ForEach-Object { [string]$_.displayName })
            [pscustomobject]@{
                Location = [string]$Location.displayName
                Countries = $list
                'Unknown countries' = [bool](Get-CAInvProperty $Location 'includeUnknownCountriesAndRegions' $false)
                'Used by' = $names -join ', '
            }
        }
        $locationById = @{}
        foreach ($location in $locations) { $locationById[[string]$location.id] = $location }
        function Get-LocationName([string] $Id) {
            if ($Id -eq 'AllTrusted') { return 'All trusted locations' }
            # The trusted IPs of the MFA service settings have a fixed id that Graph does not list under named locations.
            if ($Id -eq '00000000-0000-0000-0000-000000000000') { return 'MFA trusted IPs' }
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
                    Row = [pscustomobject]@{
                        Policy = $row.Policy
                        State = $row.State
                        Counted = $(if (Test-CAInvPolicyEnabled $policy) { 'Yes' } else { "No, $($row.State.ToLowerInvariant())" })
                        Blocks = $(if ($everywhere) { 'Everywhere' } else { @($named | ForEach-Object { Get-LocationName $_ }) -join ', ' })
                        Except = @($excluded | ForEach-Object { Get-LocationName $_ }) -join ', '
                    }
                }
            }
        })
        function Get-Evidence($Items) { @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $Items); namedLocations = $locations }) }
        $expected = 'Policies that are on together block sign-ins from untrusted locations for all users and all resources (CIS 5.2.2.15, Level 2).'
        $on = @($candidates | Where-Object { Test-CAInvPolicyEnabled $_.Policy })
        # The policies that are on count together per user, as Condition-07 does: a policy for one group covers only that group.
        # An excluded user is only named, so an exclusion of guests or external users is left out of the count: whom it covers in
        # another organization is not knowable, and it never makes this check fail.
        $counted = @($on | ForEach-Object {
            $copy = $_.Policy | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            if ($copy.conditions.users.PSObject.Properties['excludeGuestsOrExternalUsers']) { $copy.conditions.users.excludeGuestsOrExternalUsers = $null }
            $copy
        })
        $coverage = if ($on.Count -gt 0) { Get-CAInvUserCoverage -Policies $counted -Users @(Get-CAInvCoverageUser) }
        # A user that a policy excludes, and that no policy reaches, is only named (travel exceptions are normal): Failed needs a user that nobody excludes.
        $gaps = @($coverage.Uncovered | Where-Object { @($_.Exclusions).Count -eq 0 })
        if ($on.Count -gt 0 -and $coverage.Verdict -ne 'Passed' -and ($coverage.Verdict -ne 'Failed' -or $gaps.Count -gt 0)) {
            return Complete-CAInvUserCoverage -Block -Coverage $coverage -Lead 'No single policy that is on blocks sign-ins from untrusted locations for every user, and together the policies do not reach everyone.' -Expected $expected -AffectedObjects @($on | ForEach-Object { $_.Policy }) -PolicyTable @($on | ForEach-Object { $_.Row }) -Goal 'bring the users in the table under a policy that blocks sign-ins from untrusted locations.' -Link ([ordered]@{ 'Block access by location' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-by-location' })
        }
        if ($on.Count -gt 0) {
            $leftOut = @($on | ForEach-Object { $side = Get-CAInvPolicyUserSideText -Policy $_.Policy -Side exclude; if ($side) { "'$($_.Policy.displayName)' leaves out $side" } }) -join '; '
            $summary = "$(Format-CAInvCount $on.Count 'policy' 'policies') that $(if ($on.Count -eq 1) { 'is' } else { 'are' }) on $(if ($on.Count -eq 1) { 'blocks' } else { 'block' }) sign-ins by location for every user and all resources$(if ($leftOut) { ', apart from the users it leaves out' })."
            $facts = [ordered]@{}
            if ($leftOut) { $facts['Left out'] = "$leftOut. The block does not reach them." }
            $excludedText = Get-CAInvExcludedApplicationNote -Policies @($on | ForEach-Object { $_.Policy })
            if ($excludedText) { $facts['Excluded applications'] = $excludedText.Trim() }
            return Complete-CAInvTest -Passed $true -Summary $summary -Table @($on | ForEach-Object { $_.Row }) -Fact $facts -AffectedObjects @($on | ForEach-Object { $_.Policy }) -AffectedObjectType ConditionalAccess -Evidence (Get-Evidence @($on | ForEach-Object { $_.Policy })) -Fix 'Nothing to fix.'
        }
        $off = @($candidates | Where-Object { -not (Test-CAInvPolicyEnabled $_.Policy) })
        $summary = 'No single policy that is on blocks untrusted locations for all users and all resources.'
        if ($off.Count -gt 0) { $summary += " $(Format-CAInvCount $off.Count 'policy' 'policies') would do so but $(if ($off.Count -eq 1) { 'is' } else { 'are' }) not on." }
        # The first row sets the columns of the table, so policies and countries cannot share one.
        $rows = if ($off.Count -gt 0) { @($off | ForEach-Object { $_.Row }) } else { @($allCountry | ForEach-Object { Get-CountryRow $_ }) }
        $facts = [ordered]@{}
        if ($off.Count -eq 0) { $facts['Policies'] = 'No single policy, in any state, blocks an untrusted location for all users and all resources.' }
        if ($off.Count -eq 0 -and $allCountry.Count -eq 0) { $facts['Country locations'] = 'No country location exists.' }
        $countryNames = Format-CAInvFixName @($allCountry | ForEach-Object { [string]$_.displayName })
        $first = if ($countryNames) { "Go to **Entra ID** > **Conditional Access** > **Named locations** and check that $countryNames holds the countries people work from." }
        else { 'Go to **Entra ID** > **Conditional Access** > **Named locations** and create a location with the countries people work from.' }
        $readyNames = @($off | ForEach-Object { [string]$_.Policy.displayName })
        $fix = Get-CAInvPolicyFix -Goal 'create a policy that blocks sign-ins from everywhere except your own locations.' -Ready $readyNames -First $(if ($readyNames.Count -eq 0) { $first }) -Settings ([ordered]@{
                'Users, include'    = 'All users'
                'Users, exclude'    = 'Emergency accounts'
                'Target resources'  = 'All resources'
                'Network, include'  = 'Any network or location'
                'Network, exclude'  = 'The location with your countries or IP ranges'
                'Other conditions'  = 'None'
                'Grant'             = 'Block access'
            }) -WatchOut @(
            'People abroad for work or holiday are blocked. Agree first how they ask for an exception.'
            'Check that your emergency accounts are excluded before you set the policy to **On**.'
        ) -Link ([ordered]@{ 'Block access by location' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-by-location' })
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects @($off | ForEach-Object { $_.Policy }) -AffectedObjectType ConditionalAccess -Evidence (Get-Evidence @($(if ($off.Count -gt 0) { $off | ForEach-Object { $_.Policy } } else { $policies }))) -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Geographic references could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
