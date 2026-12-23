function Test-MpCAInvAuth20 {
    [MaesterTest(Id='MP.CA.Inv.Auth-20',Title='Administrators cannot use self-service password reset',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#administrator-reset-policy-differences',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All'
    try {
        $policies = @(Read-CAInvGraph -Uri 'policies/authorizationPolicy' -ApiVersion v1.0)
        if ($policies.Count -ne 1) { return Complete-CAInvTest -Skipped -SkipReason 'Authorization policy not returned' -Summary 'Graph did not return the tenant authorization policy, so the administrator setting cannot be judged.' -Fix (Get-CAInvReadFix -Permission $permission) }
        $value = $policies[0].allowedToUseSSPR
        $rows = @([pscustomobject]@{ Setting = 'Administrators can use self-service password reset (allowedToUseSSPR)'; Value = [string]$value; Needed = 'False' })
        if ($value -eq $false) {
            return Complete-CAInvTest -Passed $true -Summary 'Administrators cannot use self-service password reset.' -Table $rows -Evidence $policies -Fix 'Nothing to fix.'
        }
        if ($value -eq $true) {
            $fix = Format-CAInvFix -Goal 'turn off self-service password reset for administrators.' -Steps @(
                'Agree first how an administrator who forgot the password gets a new one: another administrator with a role that can reset it, and an emergency account as the last way in.'
                'Run `Connect-MgGraph -Scopes Policy.ReadWrite.Authorization`, then `Update-MgPolicyAuthorizationPolicy -AllowedToUseSspr:$false`.'
                'Exclude administrators from the SSPR settings for users, or they are still asked to register and cannot.'
            ) -Settings ([ordered]@{ 'allowedToUseSSPR' = 'false' }) -WatchOut 'The change can take up to 60 minutes.' -Link ([ordered]@{ 'Administrator reset policy differences' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#administrator-reset-policy-differences' })
            return Complete-CAInvTest -Passed $false -Summary 'Administrators can use self-service password reset. Whoever controls their reset methods can set a new password for the account.' -Table $rows -Expected 'allowedToUseSSPR is false on the tenant authorization policy.' -Evidence $policies -Fix $fix
        }
        Complete-CAInvTest -Skipped -SkipReason 'allowedToUseSSPR not returned' -Summary 'The allowedToUseSSPR setting is missing from the authorization policy, so the administrator setting cannot be judged.' -Table $rows -Evidence $policies -Fix (Get-CAInvReadFix -Permission $permission)
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether administrators can use self-service password reset could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
