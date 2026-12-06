function Test-MpCAInvCondition05 {
    [MaesterTest(Id='MP.CA.Inv.Condition-05',Title='Resilience defaults disabled',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults',Author='0125joel')]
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
