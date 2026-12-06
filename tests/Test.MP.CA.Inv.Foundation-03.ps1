function Test-MpCAInvFoundation03 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-03',Title='Security defaults status',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'policies/identitySecurityDefaultsEnforcementPolicy')
        if ($policies.Count -ne 1) { throw 'Security defaults did not return exactly one policy.' }
        $enabled = Get-CAInvProperty $policies[0] 'isEnabled'
        if ($enabled -isnot [bool]) {
            return Complete-CAInvTest -Skipped -Summary 'Security defaults isEnabled was absent or not a boolean.'
        }
        Complete-CAInvTest -Passed (-not $enabled) -Summary "Security defaults enabled: $enabled. Disabled is the CA migration criterion, not a universal recommendation."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security defaults could not be assessed: $($_.Exception.Message)" }
}
