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
                return Complete-CAInvTest -Investigate -Summary 'The v1.0 policies do not expose token protection and the beta policy set is empty.'
            }
            $policies = $beta
        }
        $enabled = @($policies | Where-Object {
            $_.state -eq 'enabled' -and (Get-CAInvProperty $_ 'sessionControls.secureSignInSession.isEnabled' $false)
        })
        Complete-CAInvTest -Passed ($enabled.Count -gt 0) `
            -Summary "$($enabled.Count) enabled policies use token protection; this does not prove complete user, client or application coverage." -Evidence $enabled
    }
    catch { Complete-CAInvTest -Investigate -Summary "Token protection could not be assessed: $($_.Exception.Message)" }
}
