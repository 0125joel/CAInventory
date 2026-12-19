function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='Phase-out candidate (method)',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $candidates = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 -and $null -ne $_.Observed -and $_.Observed -eq 0 })
        $days = $matrix.Window.Effective
        if ($candidates.Count -gt 0) {
            $rows = @(foreach ($row in $candidates) {
                [pscustomobject]@{
                    Method             = (Get-CAInvMethodLabel $row.Method)
                    Status             = 'On'
                    'Registered users' = $row.RegisteredUsers
                    'Sign-ins'         = "0 in $days days"
                }
            })
            if ($matrix.UnknownMethods.Count -gt 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in values' -Summary "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered by users, but not used to sign in during the last $days days: $(@($candidates | ForEach-Object { Get-CAInvMethodLabel $_.Method }) -join ', '). A listed method may still be used under a sign-in value this pack does not know: $(@($matrix.UnknownMethods) -join ', ')."
            }
            $summary = "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered by users, but not used to sign in during the last $days days. You can turn off what nobody needs."
            return Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -Evidence $candidates
        }
        if ($matrix.UnknownMethods.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in values' -Summary "Unused methods cannot be identified, because this pack does not know these sign-in values: $(@($matrix.UnknownMethods) -join ', ')."
        }
        Complete-CAInvTest -Passed $true -Summary "Every method that is on and registered was used to sign in at least once in the last $days days."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Unused methods could not be identified: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' }
}
