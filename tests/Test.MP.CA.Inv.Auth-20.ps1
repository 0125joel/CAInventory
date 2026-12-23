function Test-MpCAInvAuth20 {
    [MaesterTest(Id='MP.CA.Inv.Auth-20',Title='Administrators cannot use self-service password reset',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#administrator-reset-policy-differences',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'policies/authorizationPolicy' -ApiVersion v1.0)
        if ($policies.Count -ne 1) { return Complete-CAInvTest -Skipped -SkipReason 'Authorization policy not returned' -Summary 'Graph did not return the tenant authorization policy, so the administrator setting cannot be judged.' }
        $value = $policies[0].allowedToUseSSPR
        $rows = @([pscustomobject]@{ Setting = 'Administrators can use self-service password reset (allowedToUseSSPR)'; Value = [string]$value })
        $expected = 'Set allowedToUseSSPR to false on the tenant authorization policy (Microsoft Learn, Administrator reset policy differences). The change can take up to 60 minutes.'
        if ($value -eq $false) {
            return Complete-CAInvTest -Passed $true -Summary 'Administrators cannot use self-service password reset.' -Table $rows -Evidence $policies
        }
        if ($value -eq $true) {
            return Complete-CAInvTest -Passed $false -Summary 'Administrators can use self-service password reset. Whoever controls the reset methods of an administrator, such as a phone number and an email address, can set a new password for that account.' -Table $rows -Expected $expected -Evidence $policies
        }
        Complete-CAInvTest -Skipped -SkipReason 'allowedToUseSSPR not returned' -Summary 'The allowedToUseSSPR setting is missing from the authorization policy, so the administrator setting cannot be judged.' -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether administrators can use self-service password reset could not be checked: $($_.Exception.Message)" }
}
