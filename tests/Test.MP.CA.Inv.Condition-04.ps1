function Test-MpCAInvCondition04 {
    [MaesterTest(Id='MP.CA.Inv.Condition-04',Title='Token Protection enforced',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1550.004',Control=('cis-m365:5.2.2.16','nist-800-53-r5:SC-23'),Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $carries = @($policies | Where-Object { $null -ne (Get-CAInvProperty $_ 'sessionControls.secureSignInSession') })
        if ($carries.Count -eq 0) {
            $beta = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta)
            if ($policies.Count -gt 0 -and $beta.Count -eq 0) {
                return Complete-CAInvTest -Investigate -Summary 'Token protection could not be read: the policy list returned no policies.' -Expected 'The policies can be read in the beta version of Graph, which is where token protection is shown.'
            }
            $policies = $beta
        }
        $withTokenProtection = @($policies | Where-Object { Get-CAInvProperty $_ 'sessionControls.secureSignInSession.isEnabled' $false })
        $enabled = @($withTokenProtection | Where-Object { $_.state -eq 'enabled' })
        $rows = @($withTokenProtection | Sort-Object @{ Expression = { $_.state -ne 'enabled' } }, displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        if ($enabled.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $enabled.Count 'policy' 'policies') $(if ($enabled.Count -eq 1) { 'uses' } else { 'use' }) token protection, so stolen sign-in tokens cannot be replayed from another device." -Table $rows -AffectedObjects $enabled -AffectedObjectType ConditionalAccess -Evidence $enabled
        }
        $summary = 'No policy that is on uses token protection, so a stolen sign-in token can be replayed from another device.'
        if ($withTokenProtection.Count -gt 0) { $summary += " $(Format-CAInvCount $withTokenProtection.Count 'policy' 'policies') $(if ($withTokenProtection.Count -eq 1) { 'has' } else { 'have' }) it but $(if ($withTokenProtection.Count -eq 1) { 'is' } else { 'are' }) not on." }
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'At least one policy that is on requires token protection, for example for Exchange Online, SharePoint Online and Teams on Windows devices that are registered or joined to Entra ID.' -AffectedObjects $withTokenProtection -AffectedObjectType ConditionalAccess -Evidence $withTokenProtection
    }
    catch { Complete-CAInvTest -Investigate -Summary "Token protection could not be assessed: $($_.Exception.Message)" }
}
