function Test-MpCaiCondition05 {
    [MaesterTest(Id='MP.CAI.Condition-05',Title='Resilience defaults disabled',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $disabled = @($policies | Where-Object {
            Get-CaiProperty $_ 'sessionControls.disableResilienceDefaults' $false
        })
        Complete-CaiTest -Passed ($disabled.Count -eq 0) `
            -Summary "$($disabled.Count) policies disable resilience defaults. All policy states are included; outage behavior was not tested." -Evidence $disabled
    }
    catch { Complete-CaiTest -Investigate -Summary "Resilience defaults could not be assessed: $($_.Exception.Message)" }
}
