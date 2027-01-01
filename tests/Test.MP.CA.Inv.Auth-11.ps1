function Test-MpCAInvAuth11 {
    [MaesterTest(Id='MP.CA.Inv.Auth-11',Title='Registration readiness',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',Tag=('Auth','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'No registration report rows remain after guest and synchronization-account filtering.' -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-12` judges the administrators without a phishing-resistant method.' }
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
        $needs = @($users | Where-Object { $_.NeedsReview } | Sort-Object { [string]$_.UserPrincipalName })
        $userRows = @($needs | ForEach-Object {
                [pscustomobject]@{
                    'Needs review' = [string]$_.UserPrincipalName
                    Why            = $(if ($_.IsAdmin -and $false -eq $_.PhishingResistant) { 'Administrator without a phishing-resistant method' } else { 'Registered for MFA, but the method is not allowed' })
                }
            })
        $affected = @($needs | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
        $raw = [pscustomobject]@{ needReview = $needs; notEstablished = @($users | Where-Object { $null -eq $_.PhishingResistant }) }
        $summary = "$mfa of $(Format-CAInvCount $users.Count 'user') registered for MFA and $phish $(if ($phish -eq 1) { 'has' } else { 'have' }) a phishing-resistant method. $review $(if ($review -eq 1) { 'needs' } else { 'need' }) review."
        $facts = [ordered]@{}
        if ($notEstablished -gt 0) { $facts['Not established'] = "For $(Format-CAInvCount $notEstablished 'user') the phishing-resistant method could not be established." }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -UserTable $userRows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $(if (@($users | Where-Object { $null -eq $_.PhishingResistant -and $_.PhishingResistance.State -eq 'NotRead' }).Count -gt 0) { 'Nothing to fix: this check only lists. For the users that are not established, give the account `Policy.Read.All` and `UserAuthMethod-Passkey.Read.All` and run the test again.' } else { 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-12` judges the administrators without a phishing-resistant method.' })
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration readiness could not be read: $($_.Exception.Message)" -Expected 'The registration report, role assignments and group memberships can be read.' -Fix (Get-CAInvReadFix -Permission 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Policy.Read.All', 'UserAuthMethod-Passkey.Read.All') }
}
