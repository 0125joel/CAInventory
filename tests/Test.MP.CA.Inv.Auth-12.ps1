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

        # A proven gap is an administrator with no method that counts (false). Null means not established (read error or unknown value).
        $adminGaps = @($users | Where-Object { $_.IsAdmin -and $false -eq $_.PhishingResistant })
        $adminUnknown = @($users | Where-Object { $_.IsAdmin -and $null -eq $_.PhishingResistant })
        $adminNotRead = @($adminUnknown | Where-Object { $_.PhishingResistance.State -eq 'NotRead' })
        $adminInvestigate = @($adminUnknown | Where-Object { $_.PhishingResistance.State -eq 'Investigate' })
        $otherReview = @($users | Where-Object { $_.MfaCapable -and -not $_.MfaRegistered -and -not ($_.IsAdmin -and $false -eq $_.PhishingResistant) })
        $unknownOnly = @($adminUnknown | Where-Object { $_.Id -notin @($otherReview | ForEach-Object { $_.Id }) })

        $rows = @(@($adminGaps + $otherReview + $unknownOnly) | ForEach-Object {
            $gapText = @(@($_.PhishingResistance.TurnedOff) + @($_.PhishingResistance.Gaps) | ForEach-Object { "$($_.Label) ($($_.Reason))" })
            $issue = if ($_.IsAdmin -and $false -eq $_.PhishingResistant) {
                if ($gapText.Count -gt 0 -and @($_.PhishingResistance.TurnedOff).Count -gt 0) { "Registered but cannot be used: $($gapText -join '; ')" }
                elseif ($gapText.Count -gt 0) { "Registered but does not count: $($gapText -join '; ')" }
                elseif ($_.IsGuest) { 'Guest administrator, no phishing-resistant method in this tenant' }
                else { 'No phishing-resistant method' }
            }
            elseif ($_.IsAdmin -and $null -eq $_.PhishingResistant) { "Phishing-resistant method not established$(if ($_.MfaCapable -and -not $_.MfaRegistered) { '; can do MFA but has not registered' })" }
            else { 'Can do MFA but has not registered' }
            [pscustomobject]@{
                User    = $_.UserPrincipalName
                Admin   = [bool]$_.IsAdmin
                Issue   = $issue
                Methods = if (@($_.Methods).Count -gt 0) { @($_.Methods) } else { 'none' }
            }
        })
        $affected = @(@($adminGaps + $otherReview + $unknownOnly) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })

        if ($adminGaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $adminGaps.Count 'administrator') $(if ($adminGaps.Count -eq 1) { 'has' } else { 'have' }) no phishing-resistant method they can use (such as a passkey or Windows Hello), so a policy that requires one locks them out."
            $unestablished = $adminNotRead.Count + $adminInvestigate.Count
            if ($unestablished -gt 0) {
                $summary += " For $(Format-CAInvCount $unestablished 'other administrator') this could not be established."
            }
            if ($otherReview.Count -gt 0) {
                $summary += " $(Format-CAInvCount $otherReview.Count 'other user') can do MFA but $(if ($otherReview.Count -eq 1) { 'has' } else { 'have' }) not registered."
            }
            if ($missing.Count -gt 0) {
                $summary += " $(Format-CAInvCount $missing.Count 'other administrator') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no registration row and could not be checked."
            }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every administrator has a phishing-resistant method registered before a policy requires it.' -AffectedObjects $affected -AffectedObjectType Users -Evidence @($adminGaps + $otherReview + $unknownOnly)
        }

        # Package 5 (ZT 21782, rule 3): every administrator needs a registration row. A missing row is not a pass.
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id $missing -Max 50
            return Complete-CAInvTest -Skipped -SkipReason 'Registration row missing for administrator' -Summary "$(Format-CAInvCount $missing.Count 'administrator') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no row in the registration report, so a phishing-resistant method could not be checked: $(@($missing | ForEach-Object { [string]$names[[string]$_] }) -join ', ')." -Table $rows
        }

        # Not established: the reason comes first; an unknown value or a certificate rule is judged by a person.
        if ($adminNotRead.Count -gt 0) {
            $reason = [string]$adminNotRead[0].PhishingResistance.Reason
            return Complete-CAInvTest -Skipped -SkipReason 'Phishing-resistant methods not read' -Summary "For $(Format-CAInvCount $adminNotRead.Count 'administrator') the phishing-resistant methods could not be read, so one is not established: $reason" -Table $rows -Evidence $adminUnknown
        }
        if ($adminInvestigate.Count -gt 0) {
            $detected = @($adminInvestigate | ForEach-Object {
                $values = @($_.PhishingResistance.UnknownValues)
                $parts = @()
                if ($values.Count -gt 0) { $parts += "unknown value(s) $($values -join ', ')" }
                if (@($_.PhishingResistance.Rules).Count -gt 0) { $parts += 'a certificate whose rules decide per certificate' }
                "$($_.UserPrincipalName): $($parts -join ' and ')"
            }) -join '; '
            return Complete-CAInvTest -Investigate -Summary "Phishing-resistant method not established for $(Format-CAInvCount $adminInvestigate.Count 'administrator'). Detected: $detected. Check in the Entra admin center whether the method counts." -Table $rows -Expected 'Every administrator has a phishing-resistant method registered before a policy requires it.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $adminUnknown
        }

        $otherNote = if ($otherReview.Count -gt 0) { " $(Format-CAInvCount $otherReview.Count 'user is' 'users are') reported as able to do MFA without a registered method; the table lists them." } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Every administrator has a phishing-resistant method$(if (-not $otherNote) { ', and every user who can do MFA has registered' }).$otherNote" -Table $rows -Evidence $otherReview
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration review could not be assessed: $($_.Exception.Message)" }
}
