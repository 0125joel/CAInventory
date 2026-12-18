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
        function Test-TrustedIp($Location) {
            (Get-LocationType $Location) -eq 'IP ranges' -and (Get-CAInvProperty $Location 'isTrusted' $false) -eq $true
        }
        $references = @($policies | ForEach-Object { Get-LocationReference $_ })
        $references = @($references | Where-Object { $_ -and $_ -notin @('All', 'AllTrusted') })
        # Microsoft Learn: Entra ID Protection uses a trusted location for its risk calculation, with or without a policy.
        # 'AllTrusted' in a policy is use of every trusted IP location.
        $allTrustedPolicies = @($policies | Where-Object { 'AllTrusted' -in @(Get-LocationReference $_) })
        # Global Secure Access creates the compliant network location when signaling is turned on; it cannot be deleted
        # on its own, so an unused one is not dead configuration. Condition-12 covers it.
        $unused = @($locations | Where-Object { $_.id -notin $references -and -not ((Test-TrustedIp $_) -and $allTrustedPolicies.Count -gt 0) })
        $unreferenced = @($unused | Where-Object { (Get-LocationType $_) -ne 'Compliant network' -and -not (Test-TrustedIp $_) })
        $unusedTrusted = @($unused | Where-Object { Test-TrustedIp $_ })
        $unusedCompliant = @($unused | Where-Object { (Get-LocationType $_) -eq 'Compliant network' })
        $compliantNote = if ($unusedCompliant.Count -gt 0) { ' The compliant network location, which Global Secure Access creates itself, is not used by a policy yet; MP.CA.Inv.Condition-12 covers it.' } else { '' }
        $trustedNote = if ($unusedTrusted.Count -gt 0) { " $(Format-CAInvCount $unusedTrusted.Count 'trusted location') $(if ($unusedTrusted.Count -eq 1) { 'is' } else { 'are' }) not used by a policy, but ID Protection uses $(if ($unusedTrusted.Count -eq 1) { 'it' } else { 'them' }) for its risk calculation." } else { '' }
        $counted = $locations.Count - $unusedCompliant.Count
        $rows = @($locations | ForEach-Object {
            $location = $_
            $trusted = Get-CAInvProperty $location 'isTrusted' $null
            $users = @($policies | Where-Object { $location.id -in @(Get-LocationReference $_) -or ((Test-TrustedIp $location) -and $_ -in $allTrustedPolicies) } | ForEach-Object { [string]$_.displayName })
            $usedBy = if ($users.Count -eq 0 -and (Test-TrustedIp $location)) { 'No policy; ID Protection uses it as a trusted location' }
            elseif ($users.Count -eq 0) { 'No policy' }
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
            $usedCount = $counted - $unusedTrusted.Count
            $summary = if ($counted -eq 0) { 'No named location to check besides the compliant network location.' }
            elseif ($usedCount -eq 0) { $trustedNote.TrimStart() }
            elseif ($unusedTrusted.Count -gt 0) { "Every other named location is used by at least one policy.$trustedNote" }
            elseif ($counted -eq 1) { 'Your only named location is used by a policy.' }
            else { "All $counted named locations are used by at least one policy." }
            $summary += $compliantNote
            return Complete-CAInvTest -Passed $true -Summary $summary -Table $rows
        }
        $failRows = @($rows | Where-Object { $_.'Used by' -eq 'No policy' -and $_.Type -ne 'Compliant network' } | Select-Object Location, Type, Trusted)
        $summary = "$($unreferenced.Count) of $(Format-CAInvCount $counted 'named location') $(if ($unreferenced.Count -eq 1) { 'is' } else { 'are' }) not used by any policy. An unused location is dead configuration.$trustedNote$compliantNote"
        Complete-CAInvTest -Passed $false -Summary $summary -Table $failRows -Expected 'Every named location is used by a policy. Delete the ones you no longer need or put them to use.' -Evidence $unreferenced
    }
    catch { Complete-CAInvTest -Investigate -Summary "Named locations could not be assessed: $($_.Exception.Message)" }
}
