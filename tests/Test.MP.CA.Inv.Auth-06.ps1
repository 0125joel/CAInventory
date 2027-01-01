function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='Methods that are on but not used',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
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
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'No member registered a sign-in method that is on, so there is no use to look for.' -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-13` shows who has no method for MFA.'
        }
        # The sign-in log writes "OATH verification code" for hardware and software tokens, counted here as software.
        $oath = @($candidates | Where-Object { $_.Method -eq 'hardwareOath' }).Count -gt 0 -and @($matrix.Rows | Where-Object { $_.Method -eq 'softwareOath' -and $_.Observed -gt 0 }).Count -gt 0
        if ($matrix.UnknownMethods.Count -gt 0) { $facts['Unknown sign-in values'] = (@($matrix.UnknownMethods | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', ') }
        if ($oath) { $facts['OATH tokens'] = 'The sign-in log writes the same value for hardware and software OATH tokens, so the use of hardware OATH cannot be told.' }
        # Sign-ins that Log Analytics misses (not read from Graph either) could hold the use: non-use is not proven.
        $gapsUnknown = [string](Get-CAInvProperty $coverage 'GapError' '') -ne ''
        $canBeMissing = $gapsUnknown -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0
        $missingNote = if ($canBeMissing) { ' Sign-ins can be missing.' } else { '' }
        if ($candidates.Count -gt 0) {
            $rows = @(foreach ($row in $candidates) {
                [pscustomobject]@{
                    Method             = (Get-CAInvMethodLabel $row.Method)
                    Status             = 'On'
                    'Registered users' = $row.RegisteredUsers
                    'Sign-ins'         = $(if ($oath -and $row.Method -eq 'hardwareOath') { 'Not told apart from software OATH' } elseif ($unknown -and $null -eq $row.Observed) { 'Not known' } else { "0 in $days days" })
                }
            })
            # An unknown value or a shared OATH value can hide the use, so then the sentence claims no more than what was recognized.
            $summary = if ($oath -or $unknown) { "For $(Format-CAInvCount $candidates.Count 'method that is' 'methods that are') on and registered, this check recognized no sign-in in the last $days days.$missingNote" }
                else { "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered, but had no sign-in in the last $days days.$missingNote" }
        }
        else {
            $rows = @(foreach ($row in $judged) {
                [pscustomobject]@{ Method = (Get-CAInvMethodLabel $row.Method); Status = 'On'; 'Registered users' = $row.RegisteredUsers; 'Sign-ins' = $row.Observed }
            })
            $summary = "Every method that is on and registered was used to sign in at least once in the last $days days.$missingNote"
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-05` shows per method how many people registered and used it.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Unused methods could not be identified: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' -Fix (Get-CAInvAuthMatrixFix -ErrorRecord $_) }
}
