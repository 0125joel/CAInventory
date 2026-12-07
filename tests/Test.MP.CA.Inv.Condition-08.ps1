function Test-MpCAInvCondition08 {
    [MaesterTest(Id='MP.CA.Inv.Condition-08',Title="Deprecated grant control 'approved client app'",Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $deprecated = @($policies | Where-Object {
            $_.state -ne 'disabled' -and @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'approvedApplication'
        })
        if ($deprecated.Count -gt 0) {
            $rows = @($deprecated | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $deprecated.Count 'policy' 'policies') that $(if ($deprecated.Count -eq 1) { 'is' } else { 'are' }) not off $(if ($deprecated.Count -eq 1) { 'uses' } else { 'use' }) the approved client app control, which Microsoft is retiring. Move to the app protection policy control." -Table $rows -Expected 'No policy relies on the approved client app control. Require an app protection policy instead.' -AffectedObjects $deprecated -AffectedObjectType ConditionalAccess -Evidence $deprecated
        }
        Complete-CAInvTest -Passed $true -Summary 'No policy that is on or in report-only uses the approved client app control, which Microsoft is retiring.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Deprecated grants could not be assessed: $($_.Exception.Message)" }
}
