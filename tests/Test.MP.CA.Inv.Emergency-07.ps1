function Test-MpCAInvEmergency07 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-07',Title='Break-glass has a phishing-resistant method',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        # Microsoft's built-in Phishing-resistant MFA strength, the method map and the methods policy decide what counts.
        try { $rule = Read-CAInvPhishingResistantRule }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            return Complete-CAInvTest -Skipped -SkipReason 'Phishing-resistant strength not read' -Summary "The built-in Phishing-resistant MFA strength could not be read, so no method is established: $($_.Exception.Message)" -Evidence $accounts -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All')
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
        # Accounts that the registration report does not list: disabled, or new and not yet in the report.
        $notListed = [System.Collections.Generic.List[object]]::new()
        $evidence = @(foreach ($account in $accounts) {
            try {
                $details = @(Read-CAInvGraph -Uri "reports/authenticationMethods/userRegistrationDetails/$($account.id)" -ApiVersion v1.0)
                if ($details.Count -ne 1) { $notListed.Add($account); throw "Registration report unavailable for $($account.id)." }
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
                if (Test-CAInvGraphNotFound -ErrorRecord $_) { $notListed.Add($account) }
                $unread.Add($_.Exception.Message)
            }
        })
        $sameMethods = @($evidence | Where-Object { $_.Result.State -eq 'Yes' } | Group-Object { @($_.Result.Strong) -join '|' } | Where-Object Count -gt 1)
        $sharedSets = @($sameMethods | ForEach-Object { $_.Name })
        $rows = @($evidence | ForEach-Object {
            $r = $_.Result
            $set = @($r.Strong) -join '|'
            $issue = if ($r.State -eq 'Yes') { if ($set -in $sharedSets) { 'Same methods as another account' } else { 'No issue' } }
                elseif ($r.State -eq 'NotRead') { "Not read: $($r.Reason)" }
                elseif (@($r.UnknownValues).Count -gt 0) { "Unknown registration value: $(@($r.UnknownValues | Sort-Object -Unique) -join ', ')" }
                elseif (@($r.Rules).Count -gt 0) { 'Only a certificate method; confirm it is multifactor' }
                elseif (@($r.TurnedOff).Count -gt 0) { "Cannot be used: $(Format-Emergency07Off $r.TurnedOff)" }
                elseif (@($r.Gaps).Count -gt 0) { "Does not count: $(Format-Emergency07Off $r.Gaps)" }
                else { 'No phishing-resistant method' }
            [pscustomobject]@{ User = $_.User; 'Registered methods' = (Format-Emergency07Method $_.Methods); 'Phishing-resistant' = (Format-Emergency07Method $r.Strong); Issue = $issue }
        })
        $expected = 'Every emergency account has a phishing-resistant method that is turned on for it.'
        $raw = [pscustomobject]@{ Accounts = $accounts; Assessment = $evidence }
        $link = [ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' }
        function Get-Emergency07Affected($items) {
            $names = @($items.User)
            @($accounts | Where-Object { $_.userPrincipalName -in $names } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        }
        $advice = 'The safest choice for an emergency account is its own FIDO2 security key or a certificate.'
        $missing = @($evidence | Where-Object { $_.Result.State -eq 'No' })
        if ($missing.Count -gt 0) {
            $one = $missing.Count -eq 1
            $facts = [ordered]@{ Risk = 'A policy that requires a phishing-resistant method blocks such an account.'; Advice = $advice }
            if ($unread.Count -gt 0) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'emergency account' -Plural 'emergency accounts').Trim() }
            $steps = @(
                Get-CAInvEmergencyMethodStep -Assessment $missing
            )
            $steps = @($steps | Select-Object -First 5) + 'Sign in once with the new method to test it.'
            $fix = Format-CAInvFix -Goal "give $(Format-CAInvFixName @($missing.User)) a phishing-resistant method it can use." -Steps $steps -WatchOut 'Give each account its own key. Do not use the phone or laptop of an employee.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$($missing.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($one) { 'has' } else { 'have' }) no phishing-resistant method that $(if ($one) { 'it' } else { 'they' }) can use." -Table $rows -Fact $facts -Expected $expected -AffectedObjects (Get-Emergency07Affected $missing) -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        if ($unread.Count -gt 0) {
            # Only accounts that the report does not list: the cause is the account or the report, not a right.
            if ($notListed.Count -eq $unread.Count) {
                $disabledNotListed = @($notListed | Where-Object { (Get-CAInvProperty $_ 'accountEnabled' $true) -eq $false })
                $newNotListed = @($notListed | Where-Object { (Get-CAInvProperty $_ 'accountEnabled' $true) -ne $false })
                $steps = @(
                    if ($disabledNotListed.Count -gt 0) { "Turn on **Account enabled** for $(Format-CAInvFixName @($disabledNotListed | ForEach-Object userPrincipalName)) under **Entra ID** > **Users**. A disabled account is not listed in the registration report." }
                    if ($newNotListed.Count -gt 0) { 'The registration report can run behind for a new account: Microsoft updates it for most users within 36 hours. Run the test again later.' }
                    else { 'Run the test again when the report has the account: Microsoft updates it for most users within 36 hours.' }
                )
                $fix = Format-CAInvFix -Goal "let the registration report list $(Format-CAInvFixName @($notListed | ForEach-Object userPrincipalName))." -Steps $steps -Link ([ordered]@{ 'Authentication methods activity' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity#user-registration-details' })
                return Complete-CAInvTest -Skipped -SkipReason 'Registration report does not list an emergency account' -Summary "$(Format-CAInvCount $notListed.Count 'emergency account') $(if ($notListed.Count -eq 1) { 'is' } else { 'are' }) not in the registration report, so the methods could not be read." -Table @($evidence | ForEach-Object { [pscustomobject]@{ User = $_.User; 'Registered methods' = (Format-Emergency07Method $_.Methods); 'Phishing-resistant' = (Format-Emergency07Method $_.Result.Strong) } }) -Expected $expected -AffectedObjects (Get-Emergency07Affected $notListed) -AffectedObjectType Users -Evidence $raw -Fix $fix
            }
            throw $unread[0]
        }
        $notRead = @($evidence | Where-Object { $_.Result.State -eq 'NotRead' })
        if ($notRead.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'let the check read what the table names under Issue.' -Steps @(
                'Is it a refused read? Give the account or app that runs Maester `AuditLog.Read.All`, `Policy.Read.All`, `Group.Read.All` and `UserAuthMethod-Passkey.Read.All`.'
                'Run the test again. If the permissions were already there, try again later.'
            )
            return Complete-CAInvTest -Skipped -SkipReason 'Phishing-resistant methods not read' -Summary "For $(Format-CAInvCount $notRead.Count 'emergency account') the phishing-resistant methods could not be read." -Table $rows -Expected $expected -AffectedObjects (Get-Emergency07Affected $notRead) -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $unknownValueAccounts = @($evidence | Where-Object { @($_.Result.UnknownValues).Count -gt 0 })
        if ($unknownValueAccounts.Count -gt 0) {
            # Decision 2026-12-19: a person judges a value Microsoft added after this pack; the detected values are named.
            $names = @($unknownValueAccounts.User)
            $fix = Format-CAInvFix -Goal "find out which method each unknown value is for $(Format-CAInvFixName $names)." -Steps @(
                'Go to **Entra ID** > **Users**, open each account in the table and select **Authentication methods**.'
                'Is one of them phishing-resistant, such as a passkey or a certificate that counts as multifactor? Then this account is fine.'
                'If not, sign in as the account and register a FIDO2 security key.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "Unknown registration values: $(Format-CAInvCount $unknownValueAccounts.Count 'emergency account') may or may not have a phishing-resistant method." -Table $rows -Expected $expected -AffectedObjects (Get-Emergency07Affected $unknownValueAccounts) -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $ruleAccounts = @($evidence | Where-Object { $_.Result.State -eq 'Investigate' })
        if ($ruleAccounts.Count -gt 0) {
            $names = @($ruleAccounts.User)
            $fix = Format-CAInvFix -Goal "confirm that the certificate of $(Format-CAInvFixName $names) is multifactor." -Steps @(
                'Go to **Entra ID** > **Authentication methods** > **Policies** > **Certificate-based authentication** and read the authentication binding rules.'
                'Find the rule that applies to the certificate of this account. If it gives multifactor, the account is fine.'
                'If not, or if you are not sure, register a FIDO2 security key for the account.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $ruleAccounts.Count 'emergency account') only $(if ($ruleAccounts.Count -eq 1) { 'has' } else { 'have' }) a certificate method that may or may not be multifactor." -Table $rows -Expected $expected -AffectedObjects (Get-Emergency07Affected $ruleAccounts) -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $sharedText = if ($sameMethods.Count -gt 0) { 'Some accounts rely on the same methods, so one failing method affects them all.' } else { 'No two accounts rely on the same set.' }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account has a phishing-resistant method.' -Table $rows -Fact ([ordered]@{ Methods = $sharedText; Advice = $advice }) -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency method assessment incomplete: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'AuditLog.Read.All', 'Policy.Read.All', 'User.Read.All', 'Group.Read.All') }
}
