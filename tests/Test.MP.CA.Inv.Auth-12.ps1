function Test-MpCAInvAuth12 {
    [MaesterTest(Id='MP.CA.Inv.Auth-12',Title='Users needing review',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' }

        $adminGaps = @($users | Where-Object { $_.IsAdmin -and -not $_.PhishingResistant })
        $otherReview = @($users | Where-Object { $_.MfaCapable -and -not $_.MfaRegistered -and -not ($_.IsAdmin -and -not $_.PhishingResistant) })

        $rows = @(@($adminGaps + $otherReview) | ForEach-Object {
            [pscustomobject]@{
                User    = $_.UserPrincipalName
                Admin   = [bool]$_.IsAdmin
                Issue   = if ($_.IsAdmin -and -not $_.PhishingResistant) { 'No phishing-resistant method' } else { 'Can do MFA but has not registered' }
                Methods = if (@($_.Methods).Count -gt 0) { @($_.Methods) } else { 'none' }
            }
        })
        $affected = @(@($adminGaps + $otherReview) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })

        if ($adminGaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $adminGaps.Count 'administrator') $(if ($adminGaps.Count -eq 1) { 'has' } else { 'have' }) no phishing-resistant method (such as a passkey or Windows Hello) registered, so a policy that requires one locks them out."
            if ($otherReview.Count -gt 0) {
                $summary += " $(Format-CAInvCount $otherReview.Count 'other user') can do MFA but $(if ($otherReview.Count -eq 1) { 'has' } else { 'have' }) not registered."
            }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every administrator has a phishing-resistant method registered before a policy requires it.' -AffectedObjects $affected -AffectedObjectType Users -Evidence @($adminGaps + $otherReview)
        }

        if ($otherReview.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $otherReview.Count 'user') can do MFA but $(if ($otherReview.Count -eq 1) { 'has' } else { 'have' }) not registered a method yet." -Table $rows -AffectedObjects $affected -AffectedObjectType Users -Evidence $otherReview
        }

        Complete-CAInvTest -Passed $true -Summary 'Every administrator has a phishing-resistant method, and every user who can do MFA has registered.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration review could not be assessed: $($_.Exception.Message)" }
}
