function Test-MpCAInvCondition05 {
    [MaesterTest(Id='MP.CA.Inv.Condition-05',Title='Resilience defaults stay on',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $disabled = @($policies | Where-Object {
            Get-CAInvProperty $_ 'sessionControls.disableResilienceDefaults' $false
        })
        if ($disabled.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No policy turns off resilience defaults.' -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix 'Nothing to fix.'
        }
        $rows = @($disabled | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        # Only a policy that is on reduces resilience now; a report-only or off policy passes the setting on when it is turned on.
        $active = @($disabled | Where-Object { $_.state -eq 'enabled' })
        if ($active.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $disabled.Count 'policy' 'policies') that $(if ($disabled.Count -eq 1) { 'is' } else { 'are' }) report-only or off $(if ($disabled.Count -eq 1) { 'turns' } else { 'turn' }) off resilience defaults. That has no effect yet." -Table $rows -Fact ([ordered]@{ 'When turned on' = 'Turning such a policy on also turns off resilience defaults for the tenant.' }) -AffectedObjects $disabled -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $disabled) -Fix 'Nothing to fix.'
        }
        $fix = Format-CAInvFix -Goal "turn resilience defaults back on in $(Format-CAInvFixName @($active | Sort-Object displayName | ForEach-Object displayName))." -Steps @(
            'Go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.'
            'Under **Session**, clear **Disable resilience defaults** and save.'
            if ($disabled.Count -gt $active.Count) { 'Do the same for the report-only and off policies, before someone turns them on.' }
        ) -WatchOut 'If someone turned this off on purpose, ask why first.' -Link ([ordered]@{ 'Resilience defaults' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults' })
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $active.Count 'policy' 'policies') that $(if ($active.Count -eq 1) { 'is' } else { 'are' }) on $(if ($active.Count -eq 1) { 'turns' } else { 'turn' }) off resilience defaults, so sessions do not keep working during an outage of the primary sign-in service." -Table $rows -Expected 'No policy turns off resilience defaults.' -AffectedObjects $disabled -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $disabled) -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Resilience defaults could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
