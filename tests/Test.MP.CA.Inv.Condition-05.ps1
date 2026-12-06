function Test-MpCAInvCondition05 {
    [MaesterTest(Id='MP.CA.Inv.Condition-05',Title='Resilience defaults disabled',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $disabled = @($policies | Where-Object {
            Get-CAInvProperty $_ 'sessionControls.disableResilienceDefaults' $false
        })
        Complete-CAInvTest -Passed ($disabled.Count -eq 0) `
            -Summary "$($disabled.Count) policies disable resilience defaults. All policy states are included; outage behavior was not tested." -Evidence $disabled
    }
    catch { Complete-CAInvTest -Investigate -Summary "Resilience defaults could not be assessed: $($_.Exception.Message)" }
}
