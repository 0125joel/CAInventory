function Test-MpCaiIdentity18 {
    [MaesterTest(Id='MP.CAI.Identity-18',Title='Risky service principals',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CaiGraph 'identityProtection/riskyServicePrincipals')
        if (@($principals | Where-Object { -not (Get-CaiProperty $_ 'riskState' '') }).Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Some service principals have no risk state; the result is incomplete.'
        }
        $active = @($principals | Where-Object { $_.riskState -notin @('none', 'dismissed', 'remediated') })
        if ($active.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($active.Count) service principals have active risk; review them." -Evidence $active
        }
        Complete-CaiTest -Passed $true -Summary 'No active risky service principals were returned; this is a point-in-time observation.'
    }
    catch { Complete-CaiTest -Investigate -Summary "Risky service principals could not be read: $($_.Exception.Message). Workload Identities Premium availability is not inferred from Entra ID P2." }
}
