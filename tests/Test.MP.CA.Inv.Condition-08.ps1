function Test-MpCAInvCondition08 {
    [MaesterTest(Id='MP.CA.Inv.Condition-08',Title='No policy depends on ''approved client app''',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $deprecated = @($policies | Where-Object {
            $_.state -in 'enabled', 'enabledForReportingButNotEnforced' -and @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'approvedApplication'
        })
        # Microsoft's migration step: approved client app OR app protection policy. A policy with only the old control is not migrated.
        $migrated = @($deprecated | Where-Object { [string](Get-CAInvProperty $_ 'grantControls.operator' '') -eq 'OR' -and 'compliantApplication' -in @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) })
        $deprecated = @($deprecated | Where-Object { $_ -notin $migrated })
        if ($deprecated.Count -gt 0) {
            $rows = @($deprecated | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            $fix = Format-CAInvFix -Goal "replace $(Format-CAInvFixName @($deprecated | Sort-Object displayName | ForEach-Object displayName)) with a policy that requires an app protection policy." -Steps @(
                'Check that the users have an app protection policy for iOS and Android (`MP.CA.Inv.Device-11`).'
                'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and copy the users, resources, conditions and session controls of the old policy.'
                'Under **Grant**, copy the other controls and the operator, with the value in the table in place of the approved client app. Start with **Report-only** and look at the policy impact.'
                'Set the new policy to **On**.'
                'Turn the old policy off, and delete it later. It can no longer be edited.'
            ) -Settings ([ordered]@{ 'Grant' = 'Require app protection policy' }) -WatchOut 'A user without an app protection policy is blocked by the new policy.' -Link ([ordered]@{ 'Migrate approved client app to app protection policy' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $deprecated.Count 'policy' 'policies') that $(if ($deprecated.Count -eq 1) { 'is' } else { 'are' }) not off $(if ($deprecated.Count -eq 1) { 'uses' } else { 'use' }) the retired approved client app control, without app protection as an alternative." -Table $rows -Fact ([ordered]@{ 'Retired' = 'Microsoft retired this control on June 30, 2026. Such a policy still works, but can no longer be edited.' }) -Expected 'No policy relies on the approved client app control.' -AffectedObjects $deprecated -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $deprecated) -Fix $fix
        }
        if ($migrated.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $migrated.Count 'policy' 'policies') still $(if ($migrated.Count -eq 1) { 'accepts' } else { 'accept' }) an approved client app, but also an app protection policy, which is Microsoft's migration step." -Table @($migrated | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) -Evidence @(Get-CAInvPolicyEvidence $migrated) -Fix 'Nothing to fix.'
        }
        Complete-CAInvTest -Passed $true -Summary 'No policy that is on or in report-only uses the approved client app control, which Microsoft retired on June 30, 2026.' -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Deprecated grants could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
