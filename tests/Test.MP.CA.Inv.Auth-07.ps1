function Test-MpCAInvAuth07 {
    [MaesterTest(Id='MP.CA.Inv.Auth-07',Title='Used but not strength-eligible',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',LongRunning=$true,Tag=('Auth','Wave-Admins','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $matrix = Read-CAInvMethodMatrix
        $days = $matrix.Window.Effective
        $labels = @{ fido2 = 'Passkey (FIDO2)'; microsoftauthenticator = 'Microsoft Authenticator'; sms = 'SMS'; voice = 'Voice call'; email = 'Email one-time code'; temporaryaccesspass = 'Temporary Access Pass'; softwareoath = 'Software OATH token'; hardwareoath = 'Hardware OATH token'; x509certificate = 'Certificate-based authentication'; qrcodepin = 'QR code' }
        $gaps = @($matrix.Rows | Where-Object { $_.Observed -gt 0 -and $_.StrengthEligible -eq $false })
        $unknown = @($matrix.Rows | Where-Object { $_.Observed -gt 0 -and $null -eq $_.StrengthEligible })
        $observed = @($matrix.Rows | Where-Object { $_.Observed -gt 0 })
        $rows = @(foreach ($row in $(if ($gaps.Count -gt 0) { $gaps } elseif ($unknown.Count -gt 0) { $unknown } else { $observed })) {
            $key = ([string]$row.Method).ToLowerInvariant()
            [pscustomobject]@{
                Method             = $(if ($labels.ContainsKey($key)) { $labels[$key] } else { ([string]$row.Method) -creplace '([a-z0-9])([A-Z])', '$1 $2' })
                Status             = $(if ($row.State -eq 'enabled') { 'On' } else { 'Off' })
                'Sign-ins'         = $row.Observed
                'In a strength'    = $(if ($null -eq $row.StrengthEligible) { 'Unknown' } elseif ($row.StrengthEligible) { 'Yes' } else { 'No' })
            }
        })
        if ($gaps.Count -gt 0) {
            $summary = "$(Format-CAInvCount $gaps.Count 'method') people sign in with in the last $days days cannot satisfy any authentication strength, so a policy that requires a strength blocks those sign-ins."
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every method people sign in with can satisfy at least one authentication strength. Move those people to a method that can, or accept that they are blocked.' -Evidence $gaps
        }
        if ($unknown.Count -gt 0 -or $matrix.UnknownMethods.Count -gt 0 -or $matrix.UnmatchedUsage.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some sign-in methods or strength mappings are not recognized, so it is unclear whether people can still sign in under a strength.' -Table $rows -Expected 'Every sign-in method is recognized and has a known strength mapping.' -Evidence (@($unknown) + @($matrix.UnknownMethods) + @($matrix.UnmatchedUsage))
        }
        if ($observed.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason "No authentication method use was observed in the last $days days" -Summary "No sign-ins with a known authentication method were found in the last $days days, so there is nothing to compare with the authentication strengths."
        }
        Complete-CAInvTest -Passed $true -Summary "Every method people signed in with in the last $days days fits at least one authentication strength." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Strength eligibility of the methods in use could not be checked: $($_.Exception.Message)" -Expected 'The methods policy, authentication strengths and sign-in logs can all be read.' }
}
