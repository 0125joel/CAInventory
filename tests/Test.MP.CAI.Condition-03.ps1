function Test-MpCaiCondition03 {
    [MaesterTest(Id='MP.CAI.Condition-03',Title='Session controls',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $controls = @('signInFrequency', 'persistentBrowser', 'applicationEnforcedRestrictions', 'cloudAppSecurity')
        $matches = @($policies | Where-Object {
            $policy = $_
            @($controls | Where-Object { Get-CaiProperty $policy "sessionControls.$_.isEnabled" $false }).Count -gt 0
        })
        if ($matches.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No policy contains the session controls inventoried by this check.'
        }
        Complete-CaiTest -Passed $true -Summary "$($matches.Count) policies contain inventoried session controls, including non-enabled policies; this is not enforcement proof." -Evidence $matches
    }
    catch { Complete-CaiTest -Investigate -Summary "Session controls could not be read: $($_.Exception.Message)" }
}
