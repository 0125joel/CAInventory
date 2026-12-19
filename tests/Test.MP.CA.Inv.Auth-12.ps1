function Test-MpCAInvAuth12 {
    [MaesterTest(Id='MP.CA.Inv.Auth-12',Title='Users needing review',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $missing = $null
        $users = @(Read-CAInvRegistrationReadiness -IncludeGuestAdmin -MissingAdmin ([ref]$missing))
        $missing = @($missing | Where-Object { $_ })
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No registration report rows remain after leaving out guests that hold no admin role and synchronization accounts.' }

        $adminGaps = @($users | Where-Object { $_.IsAdmin -and -not $_.PhishingResistant })
        $otherReview = @($users | Where-Object { $_.MfaCapable -and -not $_.MfaRegistered -and -not ($_.IsAdmin -and -not $_.PhishingResistant) })

        $rows = @(@($adminGaps + $otherReview) | ForEach-Object {
            [pscustomobject]@{
                User    = $_.UserPrincipalName
                Admin   = [bool]$_.IsAdmin
                Issue   = if ($_.IsAdmin -and -not $_.PhishingResistant) { if ($_.IsGuest) { 'Guest administrator, no phishing-resistant method in this tenant' } else { 'No phishing-resistant method' } } else { 'Can do MFA but has not registered' }
                Methods = if (@($_.Methods).Count -gt 0) { @($_.Methods) } else { 'none' }
            }
        })
        $affected = @(@($adminGaps + $otherReview) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })

        if ($adminGaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $adminGaps.Count 'administrator') $(if ($adminGaps.Count -eq 1) { 'has' } else { 'have' }) no phishing-resistant method (such as a passkey or Windows Hello) registered, so a policy that requires one locks them out."
            if ($otherReview.Count -gt 0) {
                $summary += " $(Format-CAInvCount $otherReview.Count 'other user') can do MFA but $(if ($otherReview.Count -eq 1) { 'has' } else { 'have' }) not registered."
            }
            if ($missing.Count -gt 0) {
                $summary += " $(Format-CAInvCount $missing.Count 'other administrator') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no registration row and could not be checked."
            }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every administrator has a phishing-resistant method registered before a policy requires it.' -AffectedObjects $affected -AffectedObjectType Users -Evidence @($adminGaps + $otherReview)
        }

        # Package 5 (ZT 21782, rule 3): every administrator needs a registration row. A missing row is not a pass.
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id $missing -Max 50
            return Complete-CAInvTest -Skipped -SkipReason 'Registration row missing for administrator' -Summary "$(Format-CAInvCount $missing.Count 'administrator') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no row in the registration report, so a phishing-resistant method could not be checked: $(@($missing | ForEach-Object { [string]$names[[string]$_] }) -join ', ')." -Table $rows
        }

        $otherNote = if ($otherReview.Count -gt 0) { " $(Format-CAInvCount $otherReview.Count 'user is' 'users are') reported as able to do MFA without a registered method; the table lists them." } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Every administrator has a phishing-resistant method$(if (-not $otherNote) { ', and every user who can do MFA has registered' }).$otherNote" -Table $rows -Evidence $otherReview
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration review could not be assessed: $($_.Exception.Message)" }
}
