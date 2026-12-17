function Test-MpCAInvIdentity18 {
    [MaesterTest(Id='MP.CA.Inv.Identity-18',Title='Risky service principals',Product='entra',Feature='identity-protection',Area='applications',ResourceType='ServicePrincipal',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CAInvGraph 'identityProtection/riskyServicePrincipals')
        $unknownState = @($principals | Where-Object { -not (Get-CAInvProperty $_ 'riskState' '') })
        $expected = 'No service principal has an active risk state. Review each one in Identity Protection, then dismiss or remediate the risk.'
        $active = @($principals | Where-Object { (Get-CAInvProperty $_ 'riskState' '') -and $_.riskState -notin @('none', 'dismissed', 'remediated') })
        if ($active.Count -gt 0) {
            $rows = @($active | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ 'Service principal' = $_.displayName; 'Risk state' = ([regex]::Replace([string]$_.riskState, '(?<=[a-z])(?=[A-Z])', ' ').ToLower()); 'Risk level' = ([string](Get-CAInvProperty -InputObject $_ -Path 'riskLevel' -Default '')).ToLower() } })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $active.Count 'service principal') $(if ($active.Count -eq 1) { 'has' } else { 'have' }) an active risk, so $(if ($active.Count -eq 1) { 'it needs' } else { 'they need' }) a review." -Table $rows -Expected $expected -Evidence $active
        }
        if ($unknownState.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Risk state not returned' -Summary "$(Format-CAInvCount $unknownState.Count 'service principal') $(if ($unknownState.Count -eq 1) { 'has' } else { 'have' }) no risk state, so the result is incomplete."
        }
        Complete-CAInvTest -Passed $true -Summary 'No service principal has an active risk.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky service principals could not be read: $($_.Exception.Message)" }
}
