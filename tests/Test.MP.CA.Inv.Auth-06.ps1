function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='Phase-out candidate (method)',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $candidates = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 -and $null -ne $_.Observed -and $_.Observed -eq 0 })
        $days = $matrix.Window.Effective
        $coverage = Get-CAInvProperty $matrix 'Coverage' $null
        $gapNote = Format-CAInvMethodGapNote -Coverage $coverage
        if ($candidates.Count -gt 0) {
            $rows = @(foreach ($row in $candidates) {
                [pscustomobject]@{
                    Method             = (Get-CAInvMethodLabel $row.Method)
                    Status             = 'On'
                    'Registered users' = $row.RegisteredUsers
                    'Sign-ins'         = "0 in $days days"
                }
            })
            # A sign-in value this pack does not know may be one of these methods, so their non-use is not proven.
            if ($matrix.UnknownMethods.Count -gt 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in values' -Summary "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered by users, and no sign-in with $(if ($candidates.Count -eq 1) { 'it' } else { 'them' }) was recognized in the last $days days, but this pack does not know these sign-in values: $(@($matrix.UnknownMethods) -join ', ').$gapNote" -Table $rows -Evidence $candidates
            }
            # Sign-ins that Log Analytics misses (not read from Graph either) could hold the use: non-use is not proven.
            $gapsUnknown = [string](Get-CAInvProperty $coverage 'GapError' '') -ne ''
            if ($gapsUnknown -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0) {
                $reason = if ($gapsUnknown) { 'Log Analytics gaps not checked' } else { 'Log Analytics misses sign-ins' }
                return Complete-CAInvTest -Skipped -SkipReason $reason -Summary "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered by users, and no sign-in with $(if ($candidates.Count -eq 1) { 'it' } else { 'them' }) was found in the last $days days, but sign-ins can be missing, so non-use is not proven.$gapNote" -Table $rows -Evidence $candidates
            }
            # Package 5 (decision 2026-12-19): a method that is on, registered and not used in the window is Investigate, not Passed.
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered by users, but not used to sign in during the last $days days. Decide for each whether it can be turned off.$gapNote" -Table $rows -Expected 'Every method that is on is still needed. Turn off what nobody uses.' -Evidence $candidates
        }
        if ($matrix.UnknownMethods.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in values' -Summary "Unused methods cannot be identified, because this pack does not know these sign-in values: $(@($matrix.UnknownMethods) -join ', ').$gapNote"
        }
        Complete-CAInvTest -Passed $true -Summary "Every method that is on and registered was used to sign in at least once in the last $days days.$gapNote"
    }
    catch { Complete-CAInvTest -Investigate -Summary "Unused methods could not be identified: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' }
}
