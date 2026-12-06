function Test-MpCaiAuth12 {
    [MaesterTest(Id='MP.CAI.Auth-12',Title='Users needing review',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CaiRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' }
        $review = @($users | Where-Object { $_.NeedsReview })
        if ($review.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($review.Count) users are MFA-capable but not registered, or are administrators without a source-recognized phishing-resistant method." -Evidence $review
        }
        Complete-CaiTest -Passed $true -Summary 'No users met the registration-review predicates. Report latency and certificate method interpretation remain limitations.'
    }
    catch { Complete-CaiTest -Investigate -Summary "Registration review could not be assessed: $($_.Exception.Message)" }
}
