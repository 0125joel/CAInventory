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
        # A strength accepts a password only together with something else (Learn), so a password alone says nothing here.
        $second = @($observed | Where-Object { $_.Method -ne 'password' })
        $rows = @(foreach ($row in $(if ($gaps.Count -gt 0) { $gaps } elseif ($unknown.Count -gt 0) { $unknown } else { $observed })) {
            [pscustomobject]@{
                Method             = (Get-CAInvMethodLabel $row.Method)
                Status             = (Get-CAInvMethodStateLabel $row.State)
                'Sign-ins'         = $row.Observed
                'In a strength'    = $(if ($row.Method -eq 'password') { 'Only with a second method' } elseif ($null -eq $row.StrengthEligible) { if ($row.Method -eq 'x509Certificate') { 'Depends on the certificate rules' } else { 'Unknown' } } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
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
            $facts['Not known'] = (@($names | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', ')
            $certificate = @($unknown | Where-Object { $_.Method -eq 'x509Certificate' }).Count -gt 0
            $values = $names.Count - [int]$certificate
            $fix = Format-CAInvFix -Goal 'find out whether these methods fit an authentication strength.' -Steps @(
                if ($certificate) { 'Go to **Entra ID** > **Authentication methods** > **Policies** > **Certificate-based authentication** > **Configure** and look which certificates the rules make multifactor. Only those fit the built-in strengths.' }
                if ($values -gt 0) { 'Look up a sign-in with the unknown value under **Authentication Details** in **Entra ID** > **Monitoring & health** > **Sign-in logs**, to see which method it is.' }
                if ($values -gt 0) { 'Report the value at https://github.com/0125joel/CAInventory/issues, so a newer version of the pack knows it.' }
            ) -Link ([ordered]@{ 'Authentication strengths' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths' })
            return Complete-CAInvTest -Investigate -Summary "No method is proven to be outside every strength, but for $(Format-CAInvCount $names.Count 'method or sign-in value' 'methods or sign-in values') this check cannot tell." -Table $rows -MaxRows 30 -Fact $facts -Expected 'Every method people sign in with fits at least one authentication strength.' -Evidence $raw -Fix $fix
        }
        if ($second.Count -eq 0) {
            $none = if ($observed.Count -gt 0) { "People signed in with only a password in the last $days days, so there is no other method to compare." } else { "No sign-ins with a known method were found in the last $days days, so there is nothing to compare." }
            return Complete-CAInvTest -Skipped -SkipReason "No authentication method use was observed in the last $days days" -Summary $none -Fact $facts -Evidence $raw -Fix $(if ([string](Get-CAInvProperty $coverage 'GapError' '') -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0) { Get-CAInvAuthGapFix -Coverage $coverage } else { 'Nothing to fix: there is no sign-in to compare with the authentication strengths.' })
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
