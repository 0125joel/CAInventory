function Test-MpCAInvCondition03 {
    [MaesterTest(Id='MP.CA.Inv.Condition-03',Title='Session controls',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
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
