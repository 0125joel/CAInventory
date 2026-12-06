function Test-MpCAInvAuth05 {
    [MaesterTest(Id='MP.CA.Inv.Auth-05',Title='Method matrix per method',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',LongRunning=$true,Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $unknownModes = @($matrix.Rows | Where-Object { $null -eq $_.StrengthEligible })
        if ($matrix.UnknownMethods.Count -gt 0 -or $unknownModes.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Method usage or strength mappings contain unknown values; some matrix axes are incomplete.' -Evidence $matrix
        }
        if ($matrix.UnmatchedUsage.Count -gt 0 -or $matrix.UsersWithoutPreferredMethodField -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "The matrix is incomplete: $($matrix.UnmatchedUsage.Count) observed methods have no policy row and $($matrix.UsersWithoutPreferredMethodField) users have no preferred-method field in the registration report." -Evidence $matrix
        }
        Complete-CAInvTest -Passed $true -Summary "Inventoried method policy, registration, strength and measured usage for $($matrix.Rows.Count) methods over the configured $($matrix.Window.Effective)-day window. Migration state: $($matrix.MigrationState). Retention and collection completeness are not proven." -Evidence $matrix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method matrix could not be completely inventoried: $($_.Exception.Message)" }
}
