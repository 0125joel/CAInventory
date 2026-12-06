function Test-MpCaiFoundation06 {
    [MaesterTest(Id='MP.CAI.Foundation-06',Title='CA policy status recorded',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        Complete-CaiTest -Passed $true -Summary "$($policies.Count) CA policy states inventoried only; enabled, report-only and disabled are not security verdicts." -Evidence $policies
    }
    catch { Complete-CaiTest -Investigate -Summary "CA policy inventory unavailable: $($_.Exception.Message)" }
}
