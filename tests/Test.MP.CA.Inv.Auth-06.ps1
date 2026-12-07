function Test-MpCAInvAuth06 {
    [MaesterTest(Id='MP.CA.Inv.Auth-06',Title='Phase-out candidate (method)',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',LongRunning=$true,Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $candidates = @($matrix.Rows | Where-Object { $_.State -eq 'enabled' -and $_.RegisteredUsers -gt 0 -and $null -ne $_.Observed -and $_.Observed -eq 0 })
        $days = $matrix.Window.Effective
        if ($candidates.Count -gt 0) {
            $labels = @{ fido2 = 'Passkey (FIDO2)'; microsoftauthenticator = 'Microsoft Authenticator'; sms = 'SMS'; voice = 'Voice call'; email = 'Email one-time code'; temporaryaccesspass = 'Temporary Access Pass'; softwareoath = 'Software OATH token'; hardwareoath = 'Hardware OATH token'; x509certificate = 'Certificate-based authentication'; qrcodepin = 'QR code' }
            $rows = @(foreach ($row in $candidates) {
                $key = ([string]$row.Method).ToLowerInvariant()
                [pscustomobject]@{
                    Method             = $(if ($labels.ContainsKey($key)) { $labels[$key] } else { ([string]$row.Method) -creplace '([a-z0-9])([A-Z])', '$1 $2' })
                    Status             = 'On'
                    'Registered users' = $row.RegisteredUsers
                    'Sign-ins'         = "0 in $days days"
                }
            })
            $summary = "$(Format-CAInvCount $candidates.Count 'method is' 'methods are') on and registered by users, but not used to sign in during the last $days days."
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'Each method that is on is either in use or turned off. Check that nobody uses it only occasionally before you turn it off.' -Evidence $candidates
        }
        if ($matrix.UnknownMethods.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some sign-in methods could not be matched to a method in the policy, so unused methods cannot be identified reliably.' -Expected 'Every sign-in method is recognized and matched to a method in the policy.' -Evidence $matrix.UnknownMethods
        }
        Complete-CAInvTest -Passed $true -Summary "Every method that is on and registered was used to sign in at least once in the last $days days."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Unused methods could not be identified: $($_.Exception.Message)" -Expected 'The methods policy, registration report and sign-in logs can all be read.' }
}
