function Test-MpCAInvFoundation03 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-03',Title='Security defaults status',Product='entra',Feature='user-settings',Area='authentication',ResourceType='Tenant',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'policies/identitySecurityDefaultsEnforcementPolicy')
        if ($policies.Count -ne 1) { throw 'Security defaults did not return exactly one policy.' }
        $enabled = Get-CAInvProperty $policies[0] 'isEnabled'
        if ($enabled -isnot [bool]) {
            return Complete-CAInvTest -Skipped -Summary 'Security defaults could not be read: the setting is missing from the response.'
        }
        if ($enabled) {
            return Complete-CAInvTest -Passed $false -Summary 'Security defaults are on, and they cannot be combined with Conditional Access policies.' -Expected 'Security defaults are off before Conditional Access takes over.'
        }
        Complete-CAInvTest -Passed $true -Summary 'Security defaults are off, so your Conditional Access policies apply.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security defaults could not be assessed: $($_.Exception.Message)" }
}
