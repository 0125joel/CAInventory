function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='No unused method is still on',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        # A sign-in value this pack does not know leaves a method without sign-ins unknown ($null). A method with a sign-in was used either way.
        $unknown = $matrix.UnknownMethods.Count -gt 0
        # Members use email only to reset a password (Learn), and Temporary Access Pass is a way to register, which Auth-03 asks for.
        $silent = 'email', 'temporaryAccessPass'
        $registered = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 })
        $judged = @($registered | Where-Object { $_.Method -notin $silent })
        $nobody = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -eq 0 -and $_.Method -notin ($silent + 'password' + 'federatedIdentityCredential') })
        $candidates = @($judged | Where-Object { ($_.Observed -eq 0 -or ($unknown -and $null -eq $_.Observed)) })
        $days = $matrix.Window.Effective
        $coverage = Get-CAInvProperty $matrix 'Coverage' $null
        $gapNote = Format-CAInvMethodGapNote -Coverage $coverage
        $raw = Get-CAInvAuthMethodEvidence -Matrix $matrix
        $facts = [ordered]@{ 'Missing sign-ins' = ([string]$gapNote).Trim() }
        if ($nobody.Count -gt 0) { $facts['Nobody registered'] = "$(@($nobody | ForEach-Object { Get-CAInvMethodLabel $_.Method }) -join ', ')." }
        $left = @(
            if ($registered.Method -contains 'email') { 'Email, which members use only to reset a password.' }
            if ($registered.Method -contains 'temporaryAccessPass') { 'Temporary Access Pass, which is a way to register a first method.' }
        )
        if ($left.Count -gt 0) { $facts['Not judged'] = $left -join ' ' }
        if ($judged.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No registered method' -Summary 'No member registered a sign-in method that is on, so there is no use to look for.' -Fact $facts -Evidence $raw -Fix 'Nothing to fix for this check. `MP.CA.Inv.Auth-13` shows who has no method for MFA.'
        }
        # The sign-in log writes "OATH verification code" for hardware and software tokens, counted here as software.
        $oath = @($candidates | Where-Object { $_.Method -eq 'hardwareOath' }).Count -gt 0 -and @($matrix.Rows | Where-Object { $_.Method -eq 'softwareOath' -and $_.Observed -gt 0 }).Count -gt 0
        if ($matrix.UnknownMethods.Count -gt 0) { $facts['Unknown sign-in values'] = (@($matrix.UnknownMethods | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', ') }
        if ($candidates.Count -gt 0) {
            $rows = @(foreach ($row in $candidates) {
                [pscustomobject]@{
                    Method             = (Get-CAInvMethodLabel $row.Method)
                    Status             = 'On'
                    'Registered users' = $row.RegisteredUsers
                    'Sign-ins'         = $(if ($oath -and $row.Method -eq 'hardwareOath') { 'Not told apart from software OATH' } elseif ($unknown -and $null -eq $row.Observed) { 'Not known' } else { "0 in $days days" })
                }
            })
            $lead = "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered, but"
            # Sign-ins that Log Analytics misses (not read from Graph either) could hold the use: non-use is not proven.
            $gapsUnknown = [string](Get-CAInvProperty $coverage 'GapError' '') -ne ''
            if ($gapsUnknown -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0) {
                $reason = if ($gapsUnknown) { 'Log Analytics gaps not checked' } else { 'Log Analytics misses sign-ins' }
                return Complete-CAInvTest -Skipped -SkipReason $reason -Summary "$lead sign-ins of the last $days days can be missing, so non-use is not proven." -Table $rows -Fact $facts -Evidence $raw -Fix (Get-CAInvAuthGapFix -Coverage $coverage)
            }
            # Read, but a value that is not known: a human judges (decision 2026-12-24).
            if ($unknown) {
                $values = (@($matrix.UnknownMethods | ForEach-Object { "'$(ConvertTo-CAInvMarkdownCell $_)'" }) -join ', ')
                $fix = Format-CAInvFix -Goal 'find out which method the unknown sign-in value stands for.' -Steps @(
                    'Look up a sign-in with this value under **Authentication Details**: in your Log Analytics workspace (`SigninLogs`), or for recent days under **Entra ID** > **Monitoring & health** > **Sign-in logs**.'
                    'Does it stand for a method in the table? Then that method is in use.'
                    'Report the value at https://github.com/0125joel/CAInventory/issues, so a newer version of the pack knows it.'
                )
                return Complete-CAInvTest -Investigate -Summary "This pack does not know the sign-in $(if ($matrix.UnknownMethods.Count -eq 1) { 'value' } else { 'values' }) $values, so it cannot tell whether $(Format-CAInvCount $candidates.Count 'method that is on was' 'methods that are on were') used." -Table $rows -Expected 'Every method that is on is still needed. Turn off what nobody uses.' -Fact $facts -Evidence $raw -Fix $fix
            }
            # Package 5 (decision 2026-12-19): a method that is on, registered and not used in the window is Investigate, not Passed.
            $names = Format-CAInvFixName @($rows | ForEach-Object Method)
            $summary = "$lead had no sign-in in the last $days days. Decide for each whether it can be turned off."
            if ($oath) {
                $summary = "The sign-in log writes the same value for hardware and software OATH tokens, so the use of hardware OATH cannot be told."
                if ($candidates.Count -gt 1) { $summary += " The other methods in the table had no sign-in in the last $days days." }
            }
            $fix = Format-CAInvFix -Goal "decide for $names whether it stays on." -Steps @(
                'Ask the people who registered the method whether they have another one.'
                '**Not needed:** go to **Entra ID** > **Authentication methods** > **Policies**, open the method and turn it off, first for a small group.'
                '**Still needed**, for example as a backup: leave it on. The result stays Investigate, which is not an error.'
            ) -WatchOut 'Never turn off the only strong method of an emergency account.', 'People can also need a phone number or app to reset a password. This check does not see that use.' -Link ([ordered]@{ 'Manage authentication methods' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage' })
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'Every method that is on is still needed. Turn off what nobody uses.' -Fact $facts -Evidence $raw -Fix $fix
        }
        $used = @(foreach ($row in $judged) {
            [pscustomobject]@{ Method = (Get-CAInvMethodLabel $row.Method); Status = 'On'; 'Registered users' = $row.RegisteredUsers; 'Sign-ins' = $row.Observed }
        })
        Complete-CAInvTest -Passed $true -Summary "Every method that is on and registered was used to sign in at least once in the last $days days." -Table $used -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Unused methods could not be identified: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' -Fix (Get-CAInvAuthMatrixFix -ErrorRecord $_) }
}
