function Test-MpCAInvAuth04 {
    [MaesterTest(Id='MP.CA.Inv.Auth-04',Title='Authentication strengths',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $strengths = @(Read-CAInvGraph 'identity/conditionalAccess/authenticationStrength/policies')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        if ($strengths.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No authentication strengths were returned.' }
        $references = @($policies | ForEach-Object { Get-CAInvProperty $_ 'grantControls.authenticationStrength.id' '' })
        $words = @{
            password = 'Password'; fido2 = 'Passkey (FIDO2)'; windowshelloforbusiness = 'Windows Hello for Business'
            microsoftauthenticatorpush = 'Authenticator push'; devicebasedpush = 'Authenticator phone sign-in'
            temporaryaccesspassonetime = 'Temporary Access Pass (one-time)'; temporaryaccesspassmultiuse = 'Temporary Access Pass (multi-use)'
            sms = 'SMS'; voice = 'Voice call'; hardwareoath = 'Hardware OATH token'; softwareoath = 'Software OATH token'
            x509certificatesinglefactor = 'Certificate (single-factor)'; x509certificatemultifactor = 'Certificate (multifactor)'
            federatedsinglefactor = 'Federated (single-factor)'; federatedmultifactor = 'Federated (multifactor)'
        }
        $evidence = @(foreach ($strength in $strengths) {
            [pscustomobject]@{
                Id = $strength.id
                Name = $strength.displayName
                PolicyType = $strength.policyType
                AllowedCombinations = @(Get-CAInvProperty $strength 'allowedCombinations' @())
                Referenced = $strength.id -in $references
            }
        })
        $rows = @(foreach ($strength in $strengths) {
            $combinations = @(foreach ($combination in @(Get-CAInvProperty $strength 'allowedCombinations' @())) {
                $parts = @(([string]$combination -split ',') | ForEach-Object {
                    $atom = $_.Trim()
                    if ($words.ContainsKey($atom.ToLowerInvariant())) { $words[$atom.ToLowerInvariant()] } else { $atom }
                })
                $parts -join ' + '
            })
            if ($combinations.Count -gt 6) { $combinations = @($combinations | Select-Object -First 6) + "and $($combinations.Count - 6) more" }
            $users = @($policies | Where-Object { (Get-CAInvProperty $_ 'grantControls.authenticationStrength.id' '') -eq $strength.id } | ForEach-Object { $_.displayName })
            [pscustomobject]@{
                Name                = [string]$strength.displayName
                Type                = $(if ((Get-CAInvProperty $strength 'policyType' '') -eq 'builtIn') { 'Built-in' } else { 'Custom' })
                'Allowed methods'   = $combinations
                'Used by policies'  = $(if ($users.Count -eq 0) { 'None' } elseif ($users.Count -le 3) { $users -join ', ' } else { "$(@($users | Select-Object -First 3) -join ', ') and $($users.Count - 3) more" })
            }
        })
        $custom = @($strengths | Where-Object { (Get-CAInvProperty $_ 'policyType' '') -ne 'builtIn' }).Count
        $used = @($evidence | Where-Object { $_.Referenced }).Count
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$(Format-CAInvCount $strengths.Count 'authentication strength') ($($strengths.Count - $custom) built-in, $custom custom); $used of them used by a Conditional Access policy." -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication strengths could not be read: $($_.Exception.Message)" -Expected 'The authentication strengths and Conditional Access policies can be read.' }
}
