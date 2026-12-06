function Test-MpCaiAuth12 {
    [MaesterTest(Id='MP.CAI.Auth-12',Title='Users needing review',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CaiRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' }

        $adminGaps = @($users | Where-Object { $_.IsAdmin -and -not $_.PhishingResistant })
        $otherReview = @($users | Where-Object { $_.MfaCapable -and -not $_.MfaRegistered -and -not ($_.IsAdmin -and -not $_.PhishingResistant) })

        if ($adminGaps.Count -gt 0) {
            $summary = "$($adminGaps.Count) administrators have no source-recognized phishing-resistant method."
            if ($otherReview.Count -gt 0) {
                $summary += " $($otherReview.Count) other users are MFA-capable but not registered."
            }
            return Complete-CaiTest -Passed $false -Summary $summary -Evidence @($adminGaps + $otherReview)
        }

        if ($otherReview.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($otherReview.Count) users are MFA-capable but not registered." -Evidence $otherReview
        }

        Complete-CaiTest -Passed $true -Summary 'No users met the registration-review predicates. Report latency and certificate method interpretation remain limitations.'
    }
    catch { Complete-CaiTest -Investigate -Summary "Registration review could not be assessed: $($_.Exception.Message)" }
}
