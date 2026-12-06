function Test-MpCAInvCondition03 {
    [MaesterTest(Id='MP.CA.Inv.Condition-03',Title='Session controls',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-session',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $controls = @('signInFrequency', 'persistentBrowser', 'applicationEnforcedRestrictions', 'cloudAppSecurity')
        $matches = @($policies | Where-Object {
            $policy = $_
            @($controls | Where-Object { Get-CAInvProperty $policy "sessionControls.$_.isEnabled" $false }).Count -gt 0
        })
        if ($matches.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No policy contains the session controls inventoried by this check.'
        }
        Complete-CAInvTest -Passed $true -Summary "$($matches.Count) policies contain inventoried session controls, including non-enabled policies; this is not enforcement proof." -Evidence $matches
    }
    catch { Complete-CAInvTest -Investigate -Summary "Session controls could not be read: $($_.Exception.Message)" }
}
