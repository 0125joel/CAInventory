function Test-MpCAInvAuth07 {
    [MaesterTest(Id='MP.CA.Inv.Auth-07',Title='Every method in use fits an authentication strength',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $days = $matrix.Window.Effective
        $coverage = Get-CAInvProperty $matrix 'Coverage' $null
        $gapNote = Format-CAInvMethodGapNote -Coverage $coverage
        $gaps = @($matrix.Rows | Where-Object { $_.Observed -gt 0 -and $_.StrengthEligible -eq $false })
        $unknown = @($matrix.Rows | Where-Object { $_.Observed -gt 0 -and $null -eq $_.StrengthEligible })
        $observed = @($matrix.Rows | Where-Object { $_.Observed -gt 0 })
        $rows = @(foreach ($row in $(if ($gaps.Count -gt 0) { $gaps } elseif ($unknown.Count -gt 0) { $unknown } else { $observed })) {
            [pscustomobject]@{
                Method             = (Get-CAInvMethodLabel $row.Method)
                Status             = (Get-CAInvMethodStateLabel $row.State)
                'Sign-ins'         = $row.Observed
                'In a strength'    = $(if ($null -eq $row.StrengthEligible) { 'Unknown' } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
            }
        })
        if ($gaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $gaps.Count 'method') people sign in with in the last $days days cannot satisfy any authentication strength, so a policy that requires a strength blocks those sign-ins.$gapNote"
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every method people sign in with can satisfy at least one authentication strength. Move those people to a method that can, or accept that they are blocked.' -Evidence $gaps
        }
        if ($unknown.Count -gt 0 -or $matrix.UnknownMethods.Count -gt 0 -or $matrix.UnmatchedUsage.Count -gt 0) {
            $names = @(@($unknown | ForEach-Object { $_.Method }) + @($matrix.UnknownMethods) + @($matrix.UnmatchedUsage | ForEach-Object { $_.Method }) | Where-Object { $_ } | Select-Object -Unique)
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in methods' -Summary "No method in use is proven to be outside every strength, but for $(Format-CAInvCount $names.Count 'method or sign-in value' 'methods or sign-in values') it is not known: $($names -join ', ').$gapNote" -Table $rows
        }
        if ($observed.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason "No authentication method use was observed in the last $days days" -Summary "No sign-ins with a known authentication method were found in the last $days days, so there is nothing to compare with the authentication strengths."
        }
        # Coverage: the days back from now without a gap (CompleteDays). Absent coverage counts as complete.
        $complete = if ($null -eq $coverage) { [int]$days } else { [int](Get-CAInvProperty $coverage 'CompleteDays' 0) }
        $needed = if ($null -eq $coverage) { [int]$days } else { [int](Get-CAInvProperty $coverage 'NeededDays' 0) }
        if ($complete -ge [int]$days) {
            Complete-CAInvTest -Passed $true -Summary "Every method people signed in with in the last $days days fits at least one authentication strength.$gapNote" -Table $rows
        }
        elseif ($complete -ge $needed) {
            Complete-CAInvTest -Passed $true -Summary "Every method people signed in with in the last $needed days fits at least one authentication strength.$gapNote" -Table $rows
        }
        else {
            $reason = if ([string](Get-CAInvProperty $coverage 'GapError' '')) { 'Log Analytics gaps not checked' } else { 'Log Analytics misses sign-ins' }
            Complete-CAInvTest -Skipped -SkipReason $reason -Summary "No method in use was found outside every strength, but sign-ins of the last $needed days can be missing, so a method can be missing too.$gapNote" -Table $rows
        }
    }
    catch { Complete-CAInvTest -Investigate -Summary "Strength eligibility of the methods in use could not be checked: $($_.Exception.Message)" -Expected 'The methods policy, authentication strengths and sign-in logs can all be read.' }
}
