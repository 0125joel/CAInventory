function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='No unused method is still on',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $candidates = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 -and $null -ne $_.Observed -and $_.Observed -eq 0 })
        $days = $matrix.Window.Effective
        $coverage = Get-CAInvProperty $matrix 'Coverage' $null
        $gapNote = Format-CAInvMethodGapNote -Coverage $coverage
        $raw = Get-CAInvAuthMethodEvidence -Matrix $matrix
        $facts = [ordered]@{ 'Missing sign-ins' = ([string]$gapNote).Trim() }
        if ($matrix.UnknownMethods.Count -gt 0) { $facts['Unknown sign-in values'] = (@($matrix.UnknownMethods | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', ') }
        $unknownFix = 'Nothing to fix in your tenant: the pack does not know a value that Microsoft returned. Report the values in the finding at https://github.com/0125joel/CAInventory/issues.'
        if ($candidates.Count -gt 0) {
            $rows = @(foreach ($row in $candidates) {
                [pscustomobject]@{
                    Method             = (Get-CAInvMethodLabel $row.Method)
                    Status             = 'On'
                    'Registered users' = $row.RegisteredUsers
                    'Sign-ins'         = "0 in $days days"
                }
            })
            $lead = "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered, but"
            # A sign-in value this pack does not know may be one of these methods, so their non-use is not proven.
            if ($matrix.UnknownMethods.Count -gt 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in values' -Summary "$lead non-use is not proven: this pack does not know these sign-in values." -Table $rows -Fact $facts -Evidence $raw -Fix $unknownFix
            }
            # Sign-ins that Log Analytics misses (not read from Graph either) could hold the use: non-use is not proven.
            $gapsUnknown = [string](Get-CAInvProperty $coverage 'GapError' '') -ne ''
            if ($gapsUnknown -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0) {
                $reason = if ($gapsUnknown) { 'Log Analytics gaps not checked' } else { 'Log Analytics misses sign-ins' }
                return Complete-CAInvTest -Skipped -SkipReason $reason -Summary "$lead sign-ins of the last $days days can be missing, so non-use is not proven." -Table $rows -Fact $facts -Evidence $raw -Fix (Get-CAInvAuthGapFix -Coverage $coverage)
            }
            # Package 5 (decision 2026-12-19): a method that is on, registered and not used in the window is Investigate, not Passed.
            $names = Format-CAInvFixName @($rows | ForEach-Object Method)
            $fix = Format-CAInvFix -Goal "decide for $names whether it stays on." -Steps @(
                'Ask the people who registered the method whether they have another one.'
                '**Not needed:** go to **Entra ID** > **Authentication methods** > **Policies**, open the method and turn it off, first for a small group.'
                '**Still needed**, for example as a backup: leave it on. The result stays Investigate, which is not an error.'
            ) -WatchOut 'Never turn off the only strong method of an emergency account.' -Link ([ordered]@{ 'Manage authentication methods' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage' })
            return Complete-CAInvTest -Investigate -Summary "$lead had no sign-in in the last $days days. Decide for each whether it can be turned off." -Table $rows -Expected 'Every method that is on is still needed. Turn off what nobody uses.' -Fact $facts -Evidence $raw -Fix $fix
        }
        if ($matrix.UnknownMethods.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown sign-in values' -Summary 'Unused methods cannot be identified, because this pack does not know these sign-in values.' -Fact $facts -Evidence $raw -Fix $unknownFix
        }
        $used = @(foreach ($row in @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 })) {
            [pscustomobject]@{ Method = (Get-CAInvMethodLabel $row.Method); Status = 'On'; 'Registered users' = $row.RegisteredUsers; 'Sign-ins' = $row.Observed }
        })
        Complete-CAInvTest -Passed $true -Summary "Every method that is on and registered was used to sign in at least once in the last $days days." -Table $used -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Unused methods could not be identified: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' -Fix (Get-CAInvAuthMatrixFix -ErrorRecord $_) }
}
