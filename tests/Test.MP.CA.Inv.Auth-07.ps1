function Test-MpCAInvAuth07 {
    [MaesterTest(Id='MP.CA.Inv.Auth-07',Title='Used but not strength-eligible',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',LongRunning=$true,Tag=('Auth','Wave-Admins','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $gaps = @($matrix.Rows | Where-Object { $_.Observed -gt 0 -and $_.StrengthEligible -eq $false })
        $unknown = @($matrix.Rows | Where-Object { $_.Observed -gt 0 -and $null -eq $_.StrengthEligible })
        if ($gaps.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$($gaps.Count) observed methods have no mapped mode in the available strength combinations. Migration state: $($matrix.MigrationState); this compares all returned strengths, not just enforced policies." -Evidence $gaps
        }
        if ($unknown.Count -gt 0 -or $matrix.UnknownMethods.Count -gt 0 -or $matrix.UnmatchedUsage.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some observed methods or strength mappings are unknown, so eligibility is not established.' -Evidence (@($unknown) + @($matrix.UnknownMethods) + @($matrix.UnmatchedUsage))
        }
        $observed = @($matrix.Rows | Where-Object { $_.Observed -gt 0 })
        if ($observed.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No authentication method use was observed in the measured window' -Summary 'No mapped authentication methods were observed in the measured window, so there is no usage to compare with the authentication strengths.'
        }
        Complete-CAInvTest -Passed $true -Summary 'Every mapped observed method matches at least one returned strength combination. This does not establish that the strength is enforced or that all usage was collected.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Method strength eligibility could not be assessed: $($_.Exception.Message)" }
}
