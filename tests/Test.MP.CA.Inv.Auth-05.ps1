function Test-MpCAInvAuth05 {
    [MaesterTest(Id='MP.CA.Inv.Auth-05',Title='Method matrix per method',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $gapNote = Format-CAInvMethodGapNote -Coverage (Get-CAInvProperty $matrix 'Coverage' $null)
        $rows = @(foreach ($row in $matrix.Rows) {
            [pscustomobject]@{
                Method             = (Get-CAInvMethodLabel $row.Method)
                Status             = (Get-CAInvMethodStateLabel $row.State)
                'Registered users' = $(if ($null -eq $row.RegisteredUsers) { 'Not in the report' } else { $row.RegisteredUsers })
                'In a strength'    = $(if ($row.Method -eq 'password') { 'Only with a second method' } elseif ($null -eq $row.StrengthEligible) { if ($row.Method -eq 'x509Certificate') { 'Depends on the certificate rules' } else { 'Unknown' } } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
                'Sign-ins'         = $(if ($null -eq $row.Observed) { 'Unknown' } else { $row.Observed })
            }
        })
        # For a certificate the rules of the tenant decide; the pack does know the method.
        $unknownModes = @($matrix.Rows | Where-Object { $null -eq $_.StrengthEligible -and $_.Method -ne 'x509Certificate' })
        $raw = $matrix
        $gapFact = ([string]$gapNote).Trim()
        if ($matrix.UnknownMethods.Count -gt 0 -or $unknownModes.Count -gt 0) {
            $names = @(@($matrix.UnknownMethods) + @($unknownModes | ForEach-Object { $_.Method }) | Select-Object -Unique)
            $facts = [ordered]@{ 'Unknown to this pack' = (@($names | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', '); 'Missing sign-ins' = $gapFact }
            return Complete-CAInvTest -Skipped -SkipReason 'Matrix incomplete' -Summary "The matrix is incomplete, because this pack does not know $(Format-CAInvCount $names.Count 'method or sign-in value' 'methods or sign-in values')." -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix in your tenant: the pack does not know a value that Microsoft returned. Report the values in the finding at https://github.com/0125joel/CAInventory/issues.'
        }
        # Facts about the matrix, not gaps in it: they are named, and the sign-ins get a row.
        $rows += @(foreach ($usage in $matrix.UnmatchedUsage) {
            [pscustomobject]@{ Method = (Get-CAInvMethodLabel $usage.Method); Status = 'Not in the methods policy'; 'Registered users' = 'Unknown'; 'In a strength' = 'Unknown'; 'Sign-ins' = $usage.Observed }
        })
        # Password and methods managed outside the methods policy (Windows Hello for Business) are listed, not counted.
        $countable = @($matrix.Rows | Where-Object { $_.Method -ne 'password' -and $_.State -ne 'managedOutsidePolicy' })
        $onCount = @($countable | Where-Object { $_.State -eq 'enabled' }).Count
        $listed = @(@($matrix.Rows | Where-Object { $_.Method -eq 'password' -or $_.State -eq 'managedOutsidePolicy' }) | ForEach-Object { if ($_.Method -eq 'password') { 'password' } else { Get-CAInvMethodLabel $_.Method } })
        $migrationText = switch (([string]$matrix.MigrationState).ToLowerInvariant()) { 'migrationcomplete' { 'complete' } 'migrationinprogress' { 'in progress' } 'premigration' { 'not started' } default { 'unknown' } }
        $facts = [ordered]@{ 'Legacy policies' = "Migration from the legacy MFA and SSPR policies is $migrationText." }
        if ($listed.Count -gt 0) { $facts['Not counted'] = "$($listed -join ' and ') $(if ($listed.Count -eq 1) { 'is' } else { 'are' }) listed but not counted." }
        if ($matrix.UnmatchedUsage.Count -gt 0) { $facts['Without a policy row'] = "$(Format-CAInvCount $matrix.UnmatchedUsage.Count 'sign-in method has' 'sign-in methods have') no row in the methods policy." }
        if ($matrix.UsersWithoutPreferredMethodField -gt 0) { $facts['Preferred method'] = "$(Format-CAInvCount $matrix.UsersWithoutPreferredMethodField 'user has' 'users have') no preferred method in the registration report." }
        $facts['Missing sign-ins'] = $gapFact
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$onCount of $(Format-CAInvCount $countable.Count 'authentication method') $(if ($onCount -eq 1) { 'is' } else { 'are' }) on. The table shows registrations, strengths and sign-ins of the last $($matrix.Window.Effective) days." -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-06` lists the methods that nobody used.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method matrix could not be built: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' -Fix (Get-CAInvAuthMatrixFix -ErrorRecord $_) }
}
