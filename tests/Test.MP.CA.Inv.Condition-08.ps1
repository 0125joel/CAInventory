function Test-MpCAInvCondition08 {
    [MaesterTest(Id='MP.CA.Inv.Condition-08',Title='No policy depends on ''approved client app''',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $deprecated = @($policies | Where-Object {
            $_.state -ne 'disabled' -and @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'approvedApplication'
        })
        # Microsoft's migration step: approved client app OR app protection policy. A policy with only the old control is not migrated.
        $migrated = @($deprecated | Where-Object { [string](Get-CAInvProperty $_ 'grantControls.operator' '') -eq 'OR' -and 'compliantApplication' -in @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) })
        $deprecated = @($deprecated | Where-Object { $_ -notin $migrated })
        if ($deprecated.Count -gt 0) {
            $rows = @($deprecated | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $deprecated.Count 'policy' 'policies') that $(if ($deprecated.Count -eq 1) { 'is' } else { 'are' }) not off $(if ($deprecated.Count -eq 1) { 'uses' } else { 'use' }) the approved client app control without the app protection policy as an alternative. Microsoft retired that control on June 30, 2026: such a policy still works, but can no longer be edited." -Table $rows -Expected 'No policy relies on the approved client app control. Create a new policy that requires an app protection policy, and then turn off the old one, because the old one can no longer be edited.' -AffectedObjects $deprecated -AffectedObjectType ConditionalAccess -Evidence $deprecated
        }
        if ($migrated.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $migrated.Count 'policy' 'policies') still $(if ($migrated.Count -eq 1) { 'accepts' } else { 'accept' }) an approved client app, but also an app protection policy, which is the migration step Microsoft asks for." -Table @($migrated | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) -Evidence $migrated
        }
        Complete-CAInvTest -Passed $true -Summary 'No policy that is on or in report-only uses the approved client app control, which Microsoft is retiring.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Deprecated grants could not be assessed: $($_.Exception.Message)" }
}
