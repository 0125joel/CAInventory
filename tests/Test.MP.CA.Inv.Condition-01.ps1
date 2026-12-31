function Test-MpCAInvCondition01 {
    [MaesterTest(Id='MP.CA.Inv.Condition-01',Title='Named locations',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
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
        $unusedTrusted = @($unused | Where-Object { Test-TrustedIp $_ })
        $unusedCompliant = @($unused | Where-Object { (Get-LocationType $_) -eq 'Compliant network' })
        $facts = [ordered]@{}
        if ($unusedTrusted.Count -gt 0) { $facts['Trusted locations'] = "$(Format-CAInvCount $unusedTrusted.Count 'trusted location') $(if ($unusedTrusted.Count -eq 1) { 'is' } else { 'are' }) not used by a policy, but ID Protection uses $(if ($unusedTrusted.Count -eq 1) { 'it' } else { 'them' }) for its risk calculation." }
        if ($unusedCompliant.Count -gt 0) { $facts['Compliant network'] = 'Global Secure Access creates this location itself. No policy uses it yet; see MP.CA.Inv.Condition-12.' }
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
        $using = @($policies | Where-Object { @(Get-LocationReference $_).Count -gt 0 })
        $evidence = @([pscustomobject]@{ namedLocations = $locations; policiesWithLocations = @(Get-CAInvPolicyEvidence $using) })
        $ipLocations = @($locations | Where-Object { (Get-LocationType $_) -eq 'IP ranges' })
        $trustedIp = @($ipLocations | Where-Object { Test-TrustedIp $_ })
        if ($trustedIp.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$($trustedIp.Count) of $(Format-CAInvCount $ipLocations.Count 'named location') with IP ranges $(if ($trustedIp.Count -eq 1) { 'is' } else { 'are' }) marked as trusted." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $fix = Format-CAInvFix -Goal 'mark an office or network that you manage as a trusted location.' -Steps @(
            'Go to **Entra ID** > **Conditional Access** > **Named locations**.'
            'Open a location with IP ranges for the public addresses of an office or network that you manage, or create one.'
            'Select **Mark as trusted location**, and save.'
        ) -WatchOut 'Trust only addresses that you manage: a trusted location lowers the sign-in risk of everyone who signs in from it. Do not use it to leave people out of MFA.' -Link ([ordered]@{ 'Network assignment' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network' })
        Complete-CAInvTest -Passed $false -Summary 'No named location with IP ranges is marked as trusted.' -Table $rows -Fact $facts -Expected 'At least one named location with IP ranges is marked as trusted.' -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Named locations could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
