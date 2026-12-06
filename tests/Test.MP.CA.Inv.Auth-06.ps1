function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='Phase-out candidate (method)',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',LongRunning=$true,Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $candidates = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 -and $null -ne $_.Observed -and $_.Observed -eq 0 })
        if ($candidates.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Review $($candidates.Count) enabled registered methods without observed usage in the $($matrix.Window.Effective)-day window. Infrequent use, incomplete collection and migration state $($matrix.MigrationState) must be considered before phase-out." -Evidence $candidates
        }
        if ($matrix.UnknownMethods.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Unmapped usage prevents establishing which methods have no observed use.' -Evidence $matrix.UnknownMethods
        }
        Complete-CAInvTest -Passed $true -Summary 'No enabled, registered method was a zero-observed-use candidate in the measured window; this is not proof of complete log collection.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Method phase-out candidates could not be assessed: $($_.Exception.Message)" }
}
