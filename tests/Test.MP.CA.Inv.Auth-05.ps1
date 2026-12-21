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
                'Registered users' = $row.RegisteredUsers
                'In a strength'    = $(if ($null -eq $row.StrengthEligible) { 'Unknown' } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
                'Sign-ins'         = $(if ($null -eq $row.Observed) { 'Unknown' } else { $row.Observed })
            }
        })
        $unknownModes = @($matrix.Rows | Where-Object { $null -eq $_.StrengthEligible })
        if ($matrix.UnknownMethods.Count -gt 0 -or $unknownModes.Count -gt 0) {
            $names = @(@($matrix.UnknownMethods) + @($unknownModes | ForEach-Object { $_.Method }) | Select-Object -Unique)
            return Complete-CAInvTest -Skipped -SkipReason 'Matrix incomplete' -Summary "The matrix is incomplete, because this pack does not know $(Format-CAInvCount $names.Count 'method or sign-in value' 'methods or sign-in values'): $($names -join ', ').$gapNote" -Table $rows -Evidence $matrix
        }
        # Facts about the matrix, not gaps in it: they are named, and the sign-ins get a row.
        $rows += @(foreach ($usage in $matrix.UnmatchedUsage) {
            [pscustomobject]@{ Method = (Get-CAInvMethodLabel $usage.Method); Status = 'Not in the methods policy'; 'Registered users' = 'Unknown'; 'In a strength' = 'Unknown'; 'Sign-ins' = $usage.Observed }
        })
        $notes = @(
            if ($matrix.UnmatchedUsage.Count -gt 0) { " $(Format-CAInvCount $matrix.UnmatchedUsage.Count 'sign-in method has' 'sign-in methods have') no row in the methods policy." }
            if ($matrix.UsersWithoutPreferredMethodField -gt 0) { " $(Format-CAInvCount $matrix.UsersWithoutPreferredMethodField 'user has' 'users have') no preferred method in the registration report." }
        ) -join ''
        # Password and methods managed outside the methods policy (Windows Hello for Business) are listed, not counted.
        $countable = @($matrix.Rows | Where-Object { $_.Method -ne 'password' -and $_.State -ne 'managedOutsidePolicy' })
        $onCount = @($countable | Where-Object { $_.State -eq 'enabled' }).Count
        $listed = @(@($matrix.Rows | Where-Object { $_.Method -eq 'password' -or $_.State -eq 'managedOutsidePolicy' }) | ForEach-Object { if ($_.Method -eq 'password') { 'password' } else { Get-CAInvMethodLabel $_.Method } })
        $listedNote = if ($listed.Count -gt 0) { "; $($listed -join ' and ') $(if ($listed.Count -eq 1) { 'is' } else { 'are' }) listed but not counted" } else { '' }
        $migrationText = switch (([string]$matrix.MigrationState).ToLowerInvariant()) { 'migrationcomplete' { 'complete' } 'migrationinprogress' { 'in progress' } 'premigration' { 'not started' } default { 'unknown' } }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Matrix of $(Format-CAInvCount $countable.Count 'authentication method') ($onCount on$listedNote), with registrations, strength eligibility and sign-ins of the last $($matrix.Window.Effective) days. Migration from the legacy MFA and SSPR policies is $migrationText.$notes$gapNote" -Table $rows -Evidence $matrix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method matrix could not be built: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' }
}
