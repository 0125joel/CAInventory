function Test-MpCAInvIdentity18 {
    [MaesterTest(Id='MP.CA.Inv.Identity-18',Title='Risky service principals',Product='entra',Feature='identity-protection',Area='applications',ResourceType='ServicePrincipal',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CAInvGraph 'identityProtection/riskyServicePrincipals')
        if (@($principals | Where-Object { -not (Get-CAInvProperty $_ 'riskState' '') }).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some service principals have no risk state; the result is incomplete.'
        }
        $active = @($principals | Where-Object { $_.riskState -notin @('none', 'dismissed', 'remediated') })
        if ($active.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($active.Count) service principals have active risk; review them." -Evidence $active
        }
        Complete-CAInvTest -Passed $true -Summary 'No active risky service principals were returned; this is a point-in-time observation.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky service principals could not be read: $($_.Exception.Message). Workload Identities Premium availability is not inferred from Entra ID P2." }
}
