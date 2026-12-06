function Test-MpCAInvEvidence07 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-07',Title='Risky users',Product='entra',Feature='identity-protection',Area='logging-and-detection',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 capability was not detected.' }
        $users = @(Read-CAInvGraph 'identityProtection/riskyUsers')
        $unknown = @($users | Where-Object { [string]::IsNullOrWhiteSpace([string](Get-CAInvProperty $_ 'riskState' '')) })
        if ($unknown.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'One or more risky users have no risk state; the result is incomplete.'
        }
        $active = @($users | Where-Object { $_.riskState -notin @('none', 'dismissed', 'remediated') })
        if ($active.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($active.Count) users have active risk; review them." -Evidence $active
        }
        Complete-CAInvTest -Passed $true -Summary 'No active risky users were returned. This is a point-in-time observation.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky users could not be assessed: $($_.Exception.Message)" }
}
