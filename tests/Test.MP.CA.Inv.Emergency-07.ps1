function Test-MpCAInvEmergency07 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-07',Title='Break-glass has a phishing-resistant method',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' }
        $map = Read-CAInvConfig -Name 'method-strength-map'
        $methodsMap = Get-CAInvProperty -InputObject $map -Path 'methods' -Default $null
        if (-not $methodsMap) { throw 'Method-strength map unavailable.' }
        $labels = @{}
        function Format-Emergency07Method($list) {
            if (@($list).Count -eq 0) { return 'none' }
            @($list | ForEach-Object { if ($labels.ContainsKey([string]$_)) { $labels[[string]$_] } else { [string]$_ } }) -join ', '
        }
        foreach ($labelName in @(if ($methodsMap -is [System.Collections.IDictionary]) { $methodsMap.Keys } else { $methodsMap.PSObject.Properties.Name })) {
            $labels[[string]$labelName] = [string](Get-CAInvProperty -InputObject (Get-CAInvProperty -InputObject $methodsMap -Path $labelName -Default $null) -Path 'label' -Default $labelName)
        }
        $resistant = @()
        $ambiguous = @()
        $methodNames = if ($methodsMap -is [System.Collections.IDictionary]) { @($methodsMap.Keys) } else { @($methodsMap.PSObject.Properties.Name) }
        foreach ($name in $methodNames) {
            $entry = Get-CAInvProperty -InputObject $methodsMap -Path $name -Default $null
            $weight = Get-CAInvProperty -InputObject $entry -Path 'weight' -Default 0
            $mfa = Get-CAInvProperty -InputObject $entry -Path 'mfaStrength' -Default $null
            if ([int]$weight -ne 5) { continue }
            if ($mfa -eq $true) { $resistant += $name }
            elseif ($null -eq $mfa) { $ambiguous += $name }
        }
        if ($resistant.Count -eq 0) { throw 'No unambiguous phishing-resistant MFA methods defined by the catalog.' }
        # Entra decides whether a certificate counts as MFA: a tenant default, with optional rules per certificate.
        $certificateMode = ''
        $modeError = $null
        if ($ambiguous.Count -gt 0) {
            try {
                $methodPolicy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
                $x509 = if ($methodPolicy.Count -eq 1) { @(@(Get-CAInvProperty $methodPolicy[0] 'authenticationMethodConfigurations' @()) | Where-Object { (Get-CAInvProperty $_ 'id' '') -eq 'X509Certificate' }) } else { @() }
                if ($x509.Count -eq 1 -and @(Get-CAInvProperty $x509[0] 'authenticationModeConfiguration.rules' @() | Where-Object { $_ }).Count -eq 0) {
                    $certificateMode = [string](Get-CAInvProperty $x509[0] 'authenticationModeConfiguration.x509CertificateAuthenticationDefaultMode' '')
                }
            }
            catch {
                # Only matters for an account that has nothing but a certificate.
                if (-not (Test-CAInvReadError $_)) { throw }
                $modeError = $_.Exception.Message
            }
        }
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($account in $accounts) {
            try {
                $details = @(Read-CAInvGraph -Uri "reports/authenticationMethods/userRegistrationDetails/$($account.id)" -ApiVersion v1.0)
                if ($details.Count -ne 1) { throw "Registration report unavailable for $($account.id)." }
                $methods = @(Get-CAInvProperty -InputObject $details[0] -Path 'methodsRegistered' -Default @())
                $counts = if ($certificateMode -eq 'x509CertificateMultiFactor') { @($resistant) + @($ambiguous) } else { $resistant }
                $strong = @($methods | Where-Object { $_ -in $counts } | Sort-Object -Unique)
                $unclear = @($methods | Where-Object { $_ -in $ambiguous -and $_ -notin $counts -and $certificateMode -ne 'x509CertificateSingleFactor' })
                [pscustomobject]@{
                    User=$account.userPrincipalName; Methods=$methods; Strong=$strong
                    MethodSet=($strong -join '|'); Ambiguous=$unclear
                    Missing=($strong.Count -eq 0 -and $unclear.Count -eq 0)
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $unclearAccounts = @($evidence | Where-Object { $_.Strong.Count -eq 0 })
        $sameMethods = @($evidence | Where-Object { $_.Strong.Count -gt 0 } | Group-Object MethodSet | Where-Object Count -gt 1)
        $sharedSets = @($sameMethods | ForEach-Object { $_.Name })
        $rows = @($evidence | ForEach-Object {
            $issue = if ($_.Missing) { 'No phishing-resistant method' }
                elseif ($_.Strong.Count -eq 0) { 'Only a certificate method; confirm it is multifactor' }
                elseif ($_.MethodSet -in $sharedSets) { 'Same phishing-resistant methods as another emergency account' }
                else { 'No issue' }
            [pscustomobject]@{ User = $_.User; 'Registered methods' = (Format-Emergency07Method $_.Methods); 'Phishing-resistant' = (Format-Emergency07Method $_.Strong); Issue = $issue }
        })
        $affected = @($accounts | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $expected = 'Every emergency account has its own phishing-resistant method registered, such as a passkey (FIDO2) or a certificate that counts as multifactor.'
        $missing = @($evidence | Where-Object Missing -eq $true)
        if ($missing.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$($missing.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no phishing-resistant method registered, so $(if ($missing.Count -eq 1) { 'it' } else { 'they' }) cannot sign in once MFA is required.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'emergency account' -Plural 'emergency accounts')" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($unclearAccounts.Count -gt 0 -and $modeError) { throw $modeError }
        if ($unclearAccounts.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $unclearAccounts.Count 'emergency account') only $(if ($unclearAccounts.Count -eq 1) { 'has' } else { 'have' }) a certificate method that may or may not be multifactor." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $sharedText = if ($sameMethods.Count -gt 0) { 'Some accounts rely on the same methods, so one failing method affects them all.' } else { 'No two accounts rely on the same set.' }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account has a phishing-resistant method registered. $sharedText" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency method assessment incomplete: $($_.Exception.Message)" }
}
