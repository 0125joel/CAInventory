function Test-MpCAInvAuth11 {
    [MaesterTest(Id='MP.CA.Inv.Auth-11',Title='Registration readiness',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',Tag=('Auth','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' }
        $mfa = @($users | Where-Object { $_.MfaRegistered }).Count
        $passwordless = @($users | Where-Object { $_.Passwordless }).Count
        $phish = @($users | Where-Object { $_.PhishingResistant -eq $true }).Count
        $notEstablished = @($users | Where-Object { $null -eq $_.PhishingResistant }).Count
        $review = @($users | Where-Object { $_.NeedsReview }).Count
        $rows = @(
            [pscustomobject]@{ Measure = 'Users in the report'; Users = $users.Count }
            [pscustomobject]@{ Measure = 'Registered for MFA'; Users = $mfa }
            [pscustomobject]@{ Measure = 'Can sign in without a password'; Users = $passwordless }
            [pscustomobject]@{ Measure = 'Have a phishing-resistant method'; Users = $phish }
            [pscustomobject]@{ Measure = 'Need review'; Users = $review }
        )
        if ($notEstablished -gt 0) {
            $rows += [pscustomobject]@{ Measure = 'Phishing-resistant method not established'; Users = $notEstablished }
        }
        $summary = "Of $(Format-CAInvCount $users.Count 'user'), $mfa registered for MFA and $phish $(if ($phish -eq 1) { 'has' } else { 'have' }) a phishing-resistant method (such as a passkey or Windows Hello). $review $(if ($review -eq 1) { 'needs' } else { 'need' }) review."
        if ($notEstablished -gt 0) {
            $summary += " For $(Format-CAInvCount $notEstablished 'user') the phishing-resistant method could not be established."
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration readiness could not be read: $($_.Exception.Message)" -Expected 'The registration report, role assignments and group memberships can be read.' }
}
