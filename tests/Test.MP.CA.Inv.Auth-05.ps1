function Test-MpCAInvAuth05 {
    [MaesterTest(Id='MP.CA.Inv.Auth-05',Title='Method matrix per method',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',LongRunning=$true,Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $labels = @{ fido2 = 'Passkey (FIDO2)'; microsoftauthenticator = 'Microsoft Authenticator'; sms = 'SMS'; voice = 'Voice call'; email = 'Email one-time code'; temporaryaccesspass = 'Temporary Access Pass'; softwareoath = 'Software OATH token'; hardwareoath = 'Hardware OATH token'; x509certificate = 'Certificate-based authentication'; qrcodepin = 'QR code' }
        $rows = @(foreach ($row in $matrix.Rows) {
            $key = ([string]$row.Method).ToLowerInvariant()
            [pscustomobject]@{
                Method             = $(if ($labels.ContainsKey($key)) { $labels[$key] } else { ([string]$row.Method) -creplace '([a-z0-9])([A-Z])', '$1 $2' })
                Status             = $(if ($row.State -eq 'enabled') { 'On' } else { 'Off' })
                'Registered users' = $row.RegisteredUsers
                'In a strength'    = $(if ($null -eq $row.StrengthEligible) { 'Unknown' } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
                'Sign-ins'         = $(if ($null -eq $row.Observed) { 'Unknown' } else { $row.Observed })
            }
        })
        $unknownModes = @($matrix.Rows | Where-Object { $null -eq $_.StrengthEligible })
        if ($matrix.UnknownMethods.Count -gt 0 -or $unknownModes.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some sign-in methods or strength mappings could not be matched, so the matrix is incomplete.' -Table $rows -Expected 'Every method in the matrix has a known strength mapping and every sign-in method is recognized.' -Evidence $matrix
        }
        if ($matrix.UnmatchedUsage.Count -gt 0 -or $matrix.UsersWithoutPreferredMethodField -gt 0) {
            $summary = "The matrix is incomplete: $(Format-CAInvCount $matrix.UnmatchedUsage.Count 'sign-in method has' 'sign-in methods have') no row in the methods policy and $(Format-CAInvCount $matrix.UsersWithoutPreferredMethodField 'user has' 'users have') no preferred method in the registration report."
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'Every method seen in sign-ins has a row in the methods policy, and every user has a preferred method in the registration report.' -Evidence $matrix
        }
        $countable = @($matrix.Rows | Where-Object { $_.Method -ne 'password' })
        $onCount = @($countable | Where-Object { $_.State -eq 'enabled' }).Count
        $migrationText = switch (([string]$matrix.MigrationState).ToLowerInvariant()) { 'migrationcomplete' { 'complete' } 'migrationinprogress' { 'in progress' } 'premigration' { 'not started' } default { 'unknown' } }
        Complete-CAInvTest -Passed $true -Summary "Matrix of $(Format-CAInvCount $countable.Count 'authentication method') ($onCount on$(if ($countable.Count -lt $matrix.Rows.Count) { '; password is listed but not counted' })), with registrations, strength eligibility and sign-ins of the last $($matrix.Window.Effective) days. Migration from the legacy MFA and SSPR policies is $migrationText." -Table $rows -Evidence $matrix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method matrix could not be built: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' }
}
