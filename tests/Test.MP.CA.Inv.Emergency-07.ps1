function Test-MpCAInvEmergency07 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-07',Title='Break-glass has a phishing-resistant method',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' }
        # Microsoft's built-in Phishing-resistant MFA strength, the method map and the methods policy decide what counts.
        try { $rule = Read-CAInvPhishingResistantRule }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            return Complete-CAInvTest -Skipped -SkipReason 'Phishing-resistant strength not read' -Summary "The built-in Phishing-resistant MFA strength could not be read, so no method is established: $($_.Exception.Message)"
        }
        function Format-Emergency07Method($list) {
            if (@($list).Count -eq 0) { return 'none' }
            @($list | ForEach-Object { if ($rule.Labels.ContainsKey([string]$_)) { $rule.Labels[[string]$_] } else { [string]$_ } }) -join ', '
        }
        function Format-Emergency07Off($items) {
            @($items | ForEach-Object { "$($_.Label) ($($_.Reason))" }) -join '; '
        }
        # An account that cannot be read never hides a proven gap in another.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($account in $accounts) {
            try {
                $details = @(Read-CAInvGraph -Uri "reports/authenticationMethods/userRegistrationDetails/$($account.id)" -ApiVersion v1.0)
                if ($details.Count -ne 1) { throw "Registration report unavailable for $($account.id)." }
                # An empty list is an account without methods; a field that Graph does not return is not measured.
                $row = $details[0]
                $listed = if ($row -is [System.Collections.IDictionary]) { $null -ne $row['methodsRegistered'] } else { $row.PSObject.Properties['methodsRegistered'] -and $null -ne $row.PSObject.Properties['methodsRegistered'].Value }
                if (-not $listed) { throw "Registration methods are missing for $($account.id)." }
                $methods = @(Get-CAInvProperty -InputObject $row -Path 'methodsRegistered' -Default @())
                $result = Get-CAInvPhishingResistance -UserId ([string]$account.id) -Methods $methods -Rule $rule -ReadKeys
                [pscustomobject]@{ User = $account.userPrincipalName; Methods = $methods; Result = $result }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $sameMethods = @($evidence | Where-Object { $_.Result.State -eq 'Yes' } | Group-Object { @($_.Result.Strong) -join '|' } | Where-Object Count -gt 1)
        $sharedSets = @($sameMethods | ForEach-Object { $_.Name })
        $rows = @($evidence | ForEach-Object {
            $r = $_.Result
            $set = @($r.Strong) -join '|'
            $issue = if ($r.State -eq 'Yes') { if ($set -in $sharedSets) { 'Same phishing-resistant methods as another emergency account' } else { 'No issue' } }
                elseif ($r.State -eq 'NotRead') { "Not read: $($r.Reason)" }
                elseif (@($r.UnknownValues).Count -gt 0) { "Unknown registration value: $(@($r.UnknownValues | Sort-Object -Unique) -join ', ')" }
                elseif (@($r.Rules).Count -gt 0) { 'Only a certificate method; confirm it is multifactor' }
                elseif (@($r.TurnedOff).Count -gt 0) { "Cannot be used: $(Format-Emergency07Off $r.TurnedOff)" }
                elseif (@($r.Gaps).Count -gt 0) { "Does not count: $(Format-Emergency07Off $r.Gaps)" }
                else { 'No phishing-resistant method' }
            [pscustomobject]@{ User = $_.User; 'Registered methods' = (Format-Emergency07Method $_.Methods); 'Phishing-resistant' = (Format-Emergency07Method $r.Strong); Issue = $issue }
        })
        $affected = @($accounts | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $expected = 'Every emergency account has a phishing-resistant method that is turned on for it. Its own FIDO2 security key or a multifactor certificate is the safest choice.'
        $missing = @($evidence | Where-Object { $_.Result.State -eq 'No' })
        if ($missing.Count -gt 0) {
            $one = $missing.Count -eq 1
            $summary = "$($missing.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($one) { 'has' } else { 'have' }) no phishing-resistant method that $(if ($one) { 'it' } else { 'they' }) can use, so a policy that requires one blocks $(if ($one) { 'it' } else { 'them' })."
            return Complete-CAInvTest -Passed $false -Summary "$summary$(Format-CAInvUnreadNote -Reasons $unread -Singular 'emergency account' -Plural 'emergency accounts')" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $notRead = @($evidence | Where-Object { $_.Result.State -eq 'NotRead' })
        if ($notRead.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Phishing-resistant methods not read' -Summary "For $(Format-CAInvCount $notRead.Count 'emergency account') the phishing-resistant methods could not be read, so one is not established: $($notRead[0].Result.Reason)" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $unknownValueAccounts = @($evidence | Where-Object { @($_.Result.UnknownValues).Count -gt 0 })
        if ($unknownValueAccounts.Count -gt 0) {
            # Decision 2026-12-19: a person judges a value Microsoft added after this pack; the detected values are named.
            $detected = @($unknownValueAccounts | ForEach-Object { "$($_.User): $(@($_.Result.UnknownValues | Sort-Object -Unique) -join ', ')" }) -join '; '
            return Complete-CAInvTest -Investigate -Summary "Unknown registration values. The registration report has authentication method values this pack does not know, so it is not known whether they are a phishing-resistant method. Detected: $detected. Check in the Entra admin center which method each value is." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $ruleAccounts = @($evidence | Where-Object { $_.Result.State -eq 'Investigate' })
        if ($ruleAccounts.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $ruleAccounts.Count 'emergency account') only $(if ($ruleAccounts.Count -eq 1) { 'has' } else { 'have' }) a certificate method that may or may not be multifactor." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        $sharedText = if ($sameMethods.Count -gt 0) { 'Some accounts rely on the same methods, so one failing method affects them all.' } else { 'No two accounts rely on the same set.' }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account has a phishing-resistant method. $sharedText The safest choice for an emergency account is its own FIDO2 security key or a certificate." -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency method assessment incomplete: $($_.Exception.Message)" }
}
