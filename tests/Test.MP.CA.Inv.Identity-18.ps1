function Test-MpCAInvIdentity18 {
    [MaesterTest(Id='MP.CA.Inv.Identity-18',Title='No risky service principals',Product='entra',Feature='identity-protection',Area='applications',ResourceType='ServicePrincipal',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $link = [ordered]@{ 'Securing workload identities' = 'https://learn.microsoft.com/en-us/entra/id-protection/concept-workload-identity-risk' }
    $readFix = Format-CAInvFix -Goal 'let the check read the risky workload identities.' -Steps @(
        'Give the account or app that runs Maester the Microsoft Graph permission `IdentityRiskyServicePrincipal.Read.All`.'
        'The read also fails without a Microsoft Entra Workload ID Premium license.'
        'Connect again and run the test again.'
    )
    try {
        $principals = @(Read-CAInvGraph 'identityProtection/riskyServicePrincipals')
        $known = @('none', 'confirmedSafe', 'dismissed', 'remediated', 'atRisk', 'confirmedCompromised')
        $unknownState = @($principals | Where-Object { [string](Get-CAInvProperty $_ 'riskState' '') -notin $known })
        $expected = 'No service principal has an active risk state (atRisk or confirmedCompromised).'
        $active = @($principals | Where-Object { [string](Get-CAInvProperty $_ 'riskState' '') -in @('atRisk', 'confirmedCompromised') })
        $evidence = [pscustomobject]@{ returned = $principals.Count; riskyServicePrincipals = @($principals | Select-Object -First 200) }
        function Get-RiskRow($principal) { [pscustomobject]@{ 'Service principal' = [string](Get-CAInvProperty $principal 'displayName' ''); 'Risk state' = ([regex]::Replace([string](Get-CAInvProperty $principal 'riskState' ''), '(?<=[a-z])(?=[A-Z])', ' ').ToLower()); 'Risk level' = ([string](Get-CAInvProperty -InputObject $principal -Path 'riskLevel' -Default '')).ToLower() } }
        if ($active.Count -gt 0) {
            $rows = @($active | Sort-Object displayName | ForEach-Object { Get-RiskRow $_ })
            $facts = [ordered]@{}
            if ($unknownState.Count -gt 0) { $facts['Not judged'] = "$(Format-CAInvCount $unknownState.Count 'other service principal') $(if ($unknownState.Count -eq 1) { 'has' } else { 'have' }) no risk state or one this check does not know." }
            $fix = Format-CAInvFix -Goal 'clear the active risk of every service principal in the table.' -Steps @(
                "Go to **ID Protection** > **Risky workload identities** and open $(Format-CAInvFixName @($rows.'Service principal'))."
                'Look at the risk detections, the sign-ins and the audit log: were credentials added, or did it sign in from an unknown place?'
                'Compromised or not sure: add a new credential, preferably a certificate, remove all old ones, and check which secrets the application could read. Disable it when it is not needed.'
                'Not a real risk: dismiss the risk. The result stays until the risk is dismissed or remediated.'
                'Run the test again.'
            ) -WatchOut 'Removing old credentials stops the application until it uses the new one. Put the new one in place first.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $active.Count 'service principal') $(if ($active.Count -eq 1) { 'has' } else { 'have' }) an active risk, so $(if ($active.Count -eq 1) { 'it needs' } else { 'they need' }) a review." -Table $rows -Fact $facts -Expected $expected -Evidence $evidence -Fix $fix
        }
        if ($unknownState.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'find out whether the service principals in the table are at risk.' -Steps @(
                'Go to **ID Protection** > **Risky workload identities** and open each one in the table.'
                'Investigate or dismiss what you find, and run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Risk state not returned' -Summary "$(Format-CAInvCount $unknownState.Count 'service principal') $(if ($unknownState.Count -eq 1) { 'has' } else { 'have' }) no risk state or one this check does not know, so the result is incomplete." -Table @($unknownState | ForEach-Object { Get-RiskRow $_ }) -Evidence $evidence -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'No service principal has an active risk.' -Fact ([ordered]@{ 'Risk records' = "$(Format-CAInvCount $principals.Count 'service principal') with a risk record, none of them active." }) -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky service principals could not be read: $($_.Exception.Message)" -Fix $readFix }
}
