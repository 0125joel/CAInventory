function Test-MpCAInvFoundation11 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-11',Title='Number of CA policies against the tenant limit',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $summary = "$($policies.Count) of maximum 240 policies; all states count. The 192-policy warning threshold is CAInventory's 80% judgment, not a Microsoft requirement."
        $evidence = @($policies | Group-Object state | Select-Object Name,Count)
        if ($policies.Count -ge 240) { return Complete-CAInvTest -Passed $false -Summary $summary -Evidence $evidence }
        if ($policies.Count -ge 192) { return Complete-CAInvTest -Investigate -Summary $summary -Evidence $evidence }
        Complete-CAInvTest -Passed $true -Summary $summary -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Policy count unavailable: $($_.Exception.Message)" }
}
