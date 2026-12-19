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
        function Format-Emergency07Key($key) {
            $model = [string](Get-CAInvProperty $key 'model' '')
            $aaguid = [string](Get-CAInvProperty $key 'aaGuid' '')
            "Security key $(if ($model) { "($model)" } else { "($aaguid)" })"
        }
        # Only certificates come from the registration report. Passkeys are read from the account's FIDO2 methods.
        $ambiguous = @('certificateBasedAuthentication')
        $certificateStrong = @('x509CertificateMultiFactor')
        # Microsoft's classification in the registration report. Only a security key counts (Learn, emergency access).
        $keyNames = @('fido2SecurityKey', 'passKeyDeviceBound')
        # Not documented in Learn, so its meaning is not proven.
        $unclearKeyNames = @('passKeyDeviceBoundAuthenticatorHardware')
        # Entra decides whether a certificate counts as MFA: a tenant default, with optional rules per certificate.
        # A method only counts while the tenant has it turned on. $null means the setting was not returned.
        $certificateMode = ''
        $certificateState = $null
        $passkeyState = $null
        $modeError = $null
        try {
            $methodPolicy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
            $configs = if ($methodPolicy.Count -eq 1) { @(Get-CAInvProperty $methodPolicy[0] 'authenticationMethodConfigurations' @()) } else { @() }
            $x509 = @($configs | Where-Object { (Get-CAInvProperty $_ 'id' '') -eq 'X509Certificate' })
            $fido2 = @($configs | Where-Object { (Get-CAInvProperty $_ 'id' '') -eq 'Fido2' })
            if ($x509.Count -eq 1) {
                $certificateState = [string](Get-CAInvProperty $x509[0] 'state' '')
                if (@(Get-CAInvProperty $x509[0] 'authenticationModeConfiguration.rules' @() | Where-Object { $_ }).Count -eq 0) {
                    $certificateMode = [string](Get-CAInvProperty $x509[0] 'authenticationModeConfiguration.x509CertificateAuthenticationDefaultMode' '')
                }
            }
            if ($fido2.Count -eq 1) { $passkeyState = [string](Get-CAInvProperty $fido2[0] 'state' '') }
        }
        catch {
            # Only matters for an account that has nothing but a certificate or a passkey.
            if (-not (Test-CAInvReadError $_)) { throw }
            $modeError = $_.Exception.Message
        }
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($account in $accounts) {
            try {
                $details = @(Read-CAInvGraph -Uri "reports/authenticationMethods/userRegistrationDetails/$($account.id)" -ApiVersion v1.0)
                if ($details.Count -ne 1) { throw "Registration report unavailable for $($account.id)." }
                $methods = @(Get-CAInvProperty -InputObject $details[0] -Path 'methodsRegistered' -Default @())
                $strong = @()
                $off = @()
                $rules = @()
                $unknown = @()
                $unattested = @()
                $keys = @()
                $keyError = $null
                try { $keys = @(Read-CAInvGraph -Uri "users/$($account.id)/authentication/fido2Methods" -ApiVersion v1.0) }
                catch { if (-not (Test-CAInvReadError $_)) { throw }; $keyError = $_.Exception.Message }
                # A passkey on Windows, Windows Hello for Business, Platform Credential and synced passkeys do not count.
                $deviceBound = @($keys | Where-Object { [string](Get-CAInvProperty $_ 'passkeyType' '') -eq 'deviceBound' })
                $notAttested = @($deviceBound | Where-Object { [string](Get-CAInvProperty $_ 'attestationLevel' '') -ne 'attested' })
                $keyClasses = @($methods | Where-Object { $_ -in $keyNames })
                $unclearKeys = @($methods | Where-Object { $_ -in $unclearKeyNames })
                $keyLabels = @($keys | ForEach-Object { Format-Emergency07Key $_ })
                # A security key cannot sign in while the Passkey (FIDO2) method is off: proven, whatever the keys say.
                if ($keyClasses.Count -gt 0 -and $null -ne $passkeyState -and $passkeyState -ne 'enabled') {
                    $off += @($keyClasses | ForEach-Object { $labels[[string]$_] })
                    $keyError = $null
                }
                elseif ($keyClasses.Count -gt 0 -and -not $keyError) {
                    if ($deviceBound.Count -eq 0) {
                        $keyError = 'The registration report lists a security key, but Graph returned no device-bound FIDO2 method.'
                    }
                    elseif ($notAttested.Count -gt 0) {
                        # One key is not attested, so it is not known which device-bound key is the security key.
                        $unattested = @($notAttested | ForEach-Object { Format-Emergency07Key $_ })
                    }
                    elseif ($null -eq $passkeyState) { $unknown += 'passkey' }
                    else { $strong += @($keyClasses | ForEach-Object { $labels[[string]$_] }) }
                }
                elseif ($keyClasses.Count -eq 0) { $keyError = $null }
                if ($unclearKeys.Count -gt 0 -and $keyClasses.Count -eq 0) {
                    $unattested = @($unattested) + @($unclearKeys | ForEach-Object { $labels[[string]$_] })
                }
                # Certificates: the tenant default decides for the certificate method (Learn, 'Multifactor authentication for certificates').
                $certificates = @($methods | Where-Object { $_ -in $ambiguous })
                if ($certificates.Count -gt 0) {
                    if ($null -eq $certificateState) { $unknown += 'certificate' }
                    elseif ($certificateState -ne 'enabled') { $off += $certificates }
                    elseif ($certificateMode -eq 'x509CertificateMultiFactor') { $strong += $certificates }
                    elseif ($certificateMode -ne 'x509CertificateSingleFactor') { $rules += $certificates }
                }
                $multifactor = @($methods | Where-Object { $_ -in $certificateStrong })
                if ($multifactor.Count -gt 0) {
                    if ($null -eq $certificateState) { $unknown += 'certificate' }
                    elseif ($certificateState -eq 'enabled') { $strong += $multifactor }
                    else { $off += $multifactor }
                }
                # Unknown registration values may be a security key under a new name (rule 3), so they are not ruled out.
                $knownNames = if ($methodsMap -is [System.Collections.IDictionary]) { @($methodsMap.Keys) } else { @($methodsMap.PSObject.Properties.Name) }
                $unknownValues = @($methods | Where-Object { $_ -and $_ -notin $knownNames })
                $strong = @($strong | Sort-Object -Unique)
                if ($strong.Count -gt 0) { $rules = @(); $unknown = @(); $unattested = @(); $keyError = $null; $unknownValues = @() }
                [pscustomobject]@{
                    User=$account.userPrincipalName; Methods=@($methods) + $keyLabels; Strong=$strong
                    MethodSet=($strong -join '|'); Ambiguous=$rules; Unknown=$unknown; TurnedOff=@($off | Sort-Object -Unique)
                    Unattested=$unattested; KeyError=$keyError; UnknownValues=$unknownValues
                    Missing=($strong.Count -eq 0 -and $rules.Count -eq 0 -and $unknown.Count -eq 0 -and $unattested.Count -eq 0 -and $null -eq $keyError -and $unknownValues.Count -eq 0)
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
            $issue = if ($_.Missing -and $_.TurnedOff.Count -gt 0) { 'Only methods that are turned off in the Authentication methods policy' }
                elseif ($_.Missing) { 'No phishing-resistant method' }
                elseif ($null -ne $_.KeyError) { 'Security keys could not be read' }
                elseif ($_.UnknownValues.Count -gt 0) { "Unknown registration value: $(@($_.UnknownValues | Sort-Object -Unique) -join ', ')" }
                elseif ($_.Unknown.Count -gt 0) { 'The setting for its method was not returned' }
                elseif ($_.Unattested.Count -gt 0) { 'Passkey without attestation; confirm it is a security key' }
                elseif ($_.Strong.Count -eq 0) { 'Only a certificate method; confirm it is multifactor' }
                elseif ($_.MethodSet -in $sharedSets) { 'Same phishing-resistant methods as another emergency account' }
                else { 'No issue' }
            [pscustomobject]@{ User = $_.User; 'Registered methods' = (Format-Emergency07Method $_.Methods); 'Phishing-resistant' = (Format-Emergency07Method $_.Strong); Issue = $issue }
        })
        $affected = @($accounts | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $expected = 'Every emergency account has its own FIDO2 security key or a certificate that counts as multifactor.'
        $missing = @($evidence | Where-Object Missing -eq $true)
        if ($missing.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$($missing.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no phishing-resistant method registered, so $(if ($missing.Count -eq 1) { 'it' } else { 'they' }) cannot sign in once MFA is required.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'emergency account' -Plural 'emergency accounts')" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $keyErrorAccounts = @($evidence | Where-Object { $null -ne $_.KeyError })
        if ($keyErrorAccounts.Count -gt 0) {
            $firstError = $keyErrorAccounts[0].KeyError
            return Complete-CAInvTest -Skipped -SkipReason 'Security keys not read' -Summary "For $(Format-CAInvCount $keyErrorAccounts.Count 'emergency account') the FIDO2 methods could not be read, so a security key is not established: $firstError" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $unknownValueAccounts = @($unclearAccounts | Where-Object { $_.UnknownValues.Count -gt 0 })
        if ($unknownValueAccounts.Count -gt 0) {
            # Decision 2026-12-19: a person judges a value Microsoft added after this pack; the detected values are named.
            $detected = @($unknownValueAccounts | ForEach-Object { "$($_.User): $(@($_.UnknownValues | Sort-Object -Unique) -join ', ')" }) -join '; '
            return Complete-CAInvTest -Investigate -Summary "Unknown registration values. The registration report has authentication method values this pack does not know, so it is not known whether they are a security key. Detected: $detected. Check in the Entra admin center which method each value is." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $unknownAccounts = @($unclearAccounts | Where-Object { $_.Unknown.Count -gt 0 })
        if ($unknownAccounts.Count -gt 0) {
            if ($modeError) { throw $modeError }
            $unknownCertificate = @($unknownAccounts | Where-Object { 'certificate' -in $_.Unknown }).Count -gt 0
            $setting = if ($unknownCertificate) { 'Certificate' } else { 'Passkey' }
            return Complete-CAInvTest -Skipped -SkipReason "$setting setting not returned" -Summary "$(Format-CAInvCount $unknownAccounts.Count 'emergency account') only $(if ($unknownAccounts.Count -eq 1) { 'has' } else { 'have' }) $(if ($unknownCertificate) { 'a certificate method' } else { 'passkeys' }), but the Authentication methods policy did not return the $(if ($unknownCertificate) { 'certificate' } else { 'passkey' }) setting, so it is unclear whether the method is turned on." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $unattestedAccounts = @($unclearAccounts | Where-Object { $_.Unattested.Count -gt 0 })
        if ($unattestedAccounts.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $unattestedAccounts.Count 'emergency account') $(if ($unattestedAccounts.Count -eq 1) { 'has' } else { 'have' }) a device-bound passkey without attestation, or a passkey kind Microsoft does not document, so it is not proven that the account has a security key. Register the security key again under a passkey profile that enforces attestation."-Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        if ($unclearAccounts.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $unclearAccounts.Count 'emergency account') only $(if ($unclearAccounts.Count -eq 1) { 'has' } else { 'have' }) a certificate method that may or may not be multifactor." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $sharedText = if ($sameMethods.Count -gt 0) { 'Some accounts rely on the same methods, so one failing method affects them all.' } else { 'No two accounts rely on the same set.' }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account has a FIDO2 security key or a multifactor certificate registered. $sharedText" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency method assessment incomplete: $($_.Exception.Message)" }
}
