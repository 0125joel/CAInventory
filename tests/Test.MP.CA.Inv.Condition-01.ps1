function Test-MpCAInvCondition01 {
    [MaesterTest(Id='MP.CA.Inv.Condition-01',Title='Named locations',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        if ($locations.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No named locations exist, so there is nothing to check.'
        }
        function Get-LocationType($Location) {
            switch -Wildcard ([string](Get-CAInvProperty $Location '@odata.type' '')) {
                '*countryNamedLocation' { 'Countries' }
                '*ipNamedLocation' { 'IP ranges' }
                '*compliantNetworkNamedLocation' { 'Compliant network' }
                default { 'Other' }
            }
        }
        function Get-LocationReference($Policy) {
            @(Get-CAInvProperty $Policy 'conditions.locations.includeLocations' @()) +
                @(Get-CAInvProperty $Policy 'conditions.locations.excludeLocations' @())
        }
        $references = @($policies | ForEach-Object { Get-LocationReference $_ })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        # Global Secure Access creates the compliant network location when signaling is turned on; it cannot be deleted
        # on its own, so an unused one is not dead configuration. Condition-12 covers it.
        $unused = @($locations | Where-Object { $_.id -notin $references })
        $unreferenced = @($unused | Where-Object { (Get-LocationType $_) -ne 'Compliant network' })
        $unusedCompliant = @($unused | Where-Object { (Get-LocationType $_) -eq 'Compliant network' })
        $compliantNote = if ($unusedCompliant.Count -gt 0) { ' The compliant network location, which Global Secure Access creates itself, is not used by a policy yet; MP.CA.Inv.Condition-12 covers it.' } else { '' }
        $counted = $locations.Count - $unusedCompliant.Count
        $rows = @($locations | ForEach-Object {
            $location = $_
            $trusted = Get-CAInvProperty $location 'isTrusted' $null
            $users = @($policies | Where-Object { $location.id -in @(Get-LocationReference $_) } | ForEach-Object { [string]$_.displayName })
            $usedBy = if ($users.Count -eq 0) { 'No policy' }
            elseif ($users.Count -le 3) { $users -join ', ' }
            else { (@($users | Select-Object -First 3) -join ', ') + " and $($users.Count - 3) more" }
            [pscustomobject]@{
                Location = [string]$location.displayName
                Type     = Get-LocationType $location
                Trusted  = if ($null -eq $trusted) { '' } else { [bool]$trusted }
                'Used by' = $usedBy
            }
        })
        if ($unreferenced.Count -eq 0) {
            $summary = if ($counted -eq 0) { 'No named location to check besides the compliant network location.' }
            elseif ($counted -eq 1) { 'Your only named location is used by a policy.' }
            else { "All $counted named locations are used by at least one policy." }
            $summary += $compliantNote
            return Complete-CAInvTest -Passed $true -Summary $summary -Table $rows
        }
        $failRows = @($rows | Where-Object { $_.'Used by' -eq 'No policy' -and $_.Type -ne 'Compliant network' } | Select-Object Location, Type, Trusted)
        $summary = "$($unreferenced.Count) of $(Format-CAInvCount $counted 'named location') $(if ($unreferenced.Count -eq 1) { 'is' } else { 'are' }) not used by any policy. An unused location is dead configuration, and an unused trusted location is a risk if a policy links to it by accident.$compliantNote"
        Complete-CAInvTest -Passed $false -Summary $summary -Table $failRows -Expected 'Every named location is used by a policy. Delete the ones you no longer need or put them to use.' -Evidence $unreferenced
    }
    catch { Complete-CAInvTest -Investigate -Summary "Named locations could not be assessed: $($_.Exception.Message)" }
}
