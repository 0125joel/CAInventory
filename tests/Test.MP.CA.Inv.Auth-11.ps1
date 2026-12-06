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
        $phish = @($users | Where-Object { $_.PhishingResistant }).Count
        $review = @($users | Where-Object { $_.NeedsReview }).Count
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($users.Count) registration rows: MFA registered=$mfa, passwordless capable=$passwordless, source phishing-resistant method heuristic=$phish, to review=$review. The report has latency and certificate-method capability can require review."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration readiness could not be inventoried: $($_.Exception.Message)" }
}
