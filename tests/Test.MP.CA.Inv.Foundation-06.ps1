function Test-MpCAInvFoundation06 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-06',Title='CA policy status recorded',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Info',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        Complete-CAInvTest -Passed $true -Summary "$($policies.Count) CA policy states inventoried only; enabled, report-only and disabled are not security verdicts." -Evidence $policies
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA policy inventory unavailable: $($_.Exception.Message)" }
}
