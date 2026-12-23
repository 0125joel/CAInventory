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
        $raw = Get-CAInvAuthMethodEvidence -Matrix $matrix
        $facts = [ordered]@{ 'Missing sign-ins' = ([string]$gapNote).Trim() }
        if ($gaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $gaps.Count 'method') used in the last $days days $(if ($gaps.Count -eq 1) { 'fits' } else { 'fit' }) no authentication strength. A policy that requires a strength blocks those sign-ins."
            $fix = Format-CAInvFix -Goal "move the people who use $(Format-CAInvFixName @($rows | ForEach-Object Method)) to a method that fits a strength." -Steps @(
                'Go to **Entra ID** > **Monitoring & health** > **Sign-in logs** to find who uses the method.'
                'Help them register a passkey, Windows Hello for Business or Microsoft Authenticator.'
                'Require a strength only when they have moved. Start in **Report-only** to see who would be stopped.'
                'Run the test again once no sign-in with the method is left in the days it looks back.'
            ) -WatchOut 'A strength that is required too early blocks these people.' -Link ([ordered]@{ 'Authentication strengths' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths' })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -MaxRows 30 -Fact $facts -Expected 'Every method people sign in with fits at least one authentication strength.' -Evidence $raw -Fix $fix
        }
        if ($unknown.Count -gt 0 -or $matrix.UnknownMethods.Count -gt 0 -or $matrix.UnmatchedUsage.Count -gt 0) {
            $names = @(@($unknown | ForEach-Object { $_.Method }) + @($matrix.UnknownMethods) + @($matrix.UnmatchedUsage | ForEach-Object { $_.Method }) | Where-Object { $_ } | Select-Object -Unique)
            $facts['Unknown'] = (@($names | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', ')
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in methods' -Summary "No method is proven to be outside every strength, but $(Format-CAInvCount $names.Count 'method or sign-in value is' 'methods or sign-in values are') unknown." -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix in your tenant: the pack cannot place these values. Report them at https://github.com/0125joel/CAInventory/issues.'
        }
        if ($observed.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason "No authentication method use was observed in the last $days days" -Summary "No sign-ins with a known method were found in the last $days days, so there is nothing to compare." -Fact $facts -Evidence $raw -Fix $(if ([string](Get-CAInvProperty $coverage 'GapError' '') -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0) { Get-CAInvAuthGapFix -Coverage $coverage } else { 'Nothing to fix: there is no sign-in to compare with the authentication strengths.' })
        }
        # Coverage: the days back from now without a gap (CompleteDays). Absent coverage counts as complete.
        $complete = if ($null -eq $coverage) { [int]$days } else { [int](Get-CAInvProperty $coverage 'CompleteDays' 0) }
        $needed = if ($null -eq $coverage) { [int]$days } else { [int](Get-CAInvProperty $coverage 'NeededDays' 0) }
        if ($complete -ge [int]$days) {
            Complete-CAInvTest -Passed $true -Summary "Every method people signed in with in the last $days days fits at least one authentication strength." -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        elseif ($complete -ge $needed) {
            Complete-CAInvTest -Passed $true -Summary "Every method people signed in with in the last $needed days fits at least one authentication strength." -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        else {
            $reason = if ([string](Get-CAInvProperty $coverage 'GapError' '')) { 'Log Analytics gaps not checked' } else { 'Log Analytics misses sign-ins' }
            Complete-CAInvTest -Skipped -SkipReason $reason -Summary "No method was found outside every strength, but sign-ins of the last $needed days can be missing." -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix (Get-CAInvAuthGapFix -Coverage $coverage)
        }
    }
    catch { Complete-CAInvTest -Investigate -Summary "Strength eligibility of the methods in use could not be checked: $($_.Exception.Message)" -Expected 'The methods policy, authentication strengths and sign-in logs can all be read.' -Fix (Get-CAInvAuthMatrixFix -ErrorRecord $_) }
}
