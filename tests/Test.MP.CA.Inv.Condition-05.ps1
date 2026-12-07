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
        if ($disabled.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No policy turns off resilience defaults.'
        }
        $rows = @($disabled | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        # Only a policy that is on reduces resilience now; a report-only or off policy passes the setting on when it is turned on.
        $active = @($disabled | Where-Object { $_.state -eq 'enabled' })
        if ($active.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $disabled.Count 'policy' 'policies') that $(if ($disabled.Count -eq 1) { 'is' } else { 'are' }) report-only or off $(if ($disabled.Count -eq 1) { 'turns' } else { 'turn' }) off resilience defaults. That has no effect yet, but whoever turns $(if ($disabled.Count -eq 1) { 'it' } else { 'one' }) on also turns off resilience defaults for the tenant." -Table $rows -Expected 'No policy turns off resilience defaults, or the setting is a documented choice before the policy is turned on.' -AffectedObjects $disabled -AffectedObjectType ConditionalAccess -Evidence $disabled
        }
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $active.Count 'policy' 'policies') that $(if ($active.Count -eq 1) { 'is' } else { 'are' }) on $(if ($active.Count -eq 1) { 'turns' } else { 'turn' }) off resilience defaults, so existing sessions do not keep working during an outage of the primary sign-in service." -Table $rows -Expected 'No policy turns off resilience defaults. Turn them back on unless you have a reason not to.' -AffectedObjects $disabled -AffectedObjectType ConditionalAccess -Evidence $disabled
    }
    catch { Complete-CAInvTest -Investigate -Summary "Resilience defaults could not be assessed: $($_.Exception.Message)" }
}
