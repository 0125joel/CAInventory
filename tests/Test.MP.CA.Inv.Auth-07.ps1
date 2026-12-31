function Test-MpCAInvAuth07 {
    [MaesterTest(Id='MP.CA.Inv.Auth-07',Title='Methods in use that fit no authentication strength',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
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
        # The table of today: the methods that fit no strength come first, then the other methods in use.
        $gapMethods = @($gaps | ForEach-Object { $_.Method })
        $rows = @(foreach ($row in @($gaps) + @($observed | Where-Object { $_.Method -notin $gapMethods })) {
            [pscustomobject]@{
                Method             = (Get-CAInvMethodLabel $row.Method)
                Status             = (Get-CAInvMethodStateLabel $row.State)
                'Sign-ins'         = $row.Observed
                'In a strength'    = $(if ($row.Method -eq 'password') { 'Only with a second method' } elseif ($null -eq $row.StrengthEligible) { if ($row.Method -eq 'x509Certificate') { 'Depends on the certificate rules' } else { 'Unknown' } } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
            }
        })
        $raw = Get-CAInvAuthMethodEvidence -Matrix $matrix
        # Facts, not gaps: a value this pack does not know and sign-ins that may be missing are named, and the result stays Inventory.
        $facts = [ordered]@{ 'Missing sign-ins' = ([string]$gapNote).Trim() }
        $names = @()
        if ($unknown.Count -gt 0 -or $matrix.UnknownMethods.Count -gt 0 -or $matrix.UnmatchedUsage.Count -gt 0) {
            $names = @(@($unknown | ForEach-Object { $_.Method }) + @($matrix.UnknownMethods) + @($matrix.UnmatchedUsage | ForEach-Object { $_.Method }) | Where-Object { $_ } | Select-Object -Unique)
            $facts['Not known'] = (@($names | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', ')
        }
        $canBeMissing = [string](Get-CAInvProperty $coverage 'GapError' '') -ne '' -or @(Get-CAInvProperty $coverage 'Missing' @()).Count -gt 0
        $missingNote = if ($canBeMissing) { ' Sign-ins can be missing.' } else { '' }
        if ($gaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $gaps.Count 'method') used in the last $days days $(if ($gaps.Count -eq 1) { 'fits' } else { 'fit' }) no authentication strength. A policy that requires a strength blocks those sign-ins.$missingNote"
        }
        elseif ($names.Count -gt 0) {
            $summary = "No method used in the last $days days is known to fall outside every strength, but for $(Format-CAInvCount $names.Count 'method or sign-in value' 'methods or sign-in values') this check cannot tell.$missingNote"
        }
        elseif ($second.Count -eq 0) {
            $none = if ($observed.Count -gt 0) { "People signed in with only a password in the last $days days, so there is no other method to compare." } else { "No sign-ins with a known method were found in the last $days days, so there is nothing to compare." }
            $summary = "$none$missingNote"
        }
        else {
            $summary = "Every method people signed in with in the last $days days fits at least one authentication strength.$missingNote"
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-04` shows which methods each authentication strength allows.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Strength eligibility of the methods in use could not be checked: $($_.Exception.Message)" -Expected 'The methods policy, authentication strengths and sign-in logs can all be read.' -Fix (Get-CAInvAuthMatrixFix -ErrorRecord $_) }
}
