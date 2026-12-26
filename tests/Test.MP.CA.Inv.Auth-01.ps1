function Test-MpCAInvAuth01 {
    [MaesterTest(Id='MP.CA.Inv.Auth-01',Title='Authentication methods policy per method',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $configs = @(Get-CAInvProperty $policy[0] 'authenticationMethodConfigurations' @())
        if ($configs.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No method settings returned' -Summary 'The authentication methods policy returned no method settings, so the legacy MFA and SSPR policies may still decide.' -Evidence $policy -Fix 'Nothing to fix: there is no method setting to list. `MP.CA.Inv.Auth-02` shows whether the legacy MFA and SSPR policies still decide.'
        }
        $migration = [string](Get-CAInvProperty $policy[0] 'policyMigrationState' '')
        $migrationText = switch ($migration.ToLowerInvariant()) {
            'migrationcomplete' { 'complete' }
            'migrationinprogress' { 'in progress' }
            'premigration' { 'not started' }
            default { 'unknown' }
        }
        $labels = @{ fido2 = 'Passkey (FIDO2)'; microsoftauthenticator = 'Microsoft Authenticator'; sms = 'SMS'; voice = 'Voice call'; email = 'Email one-time code'; temporaryaccesspass = 'Temporary Access Pass'; softwareoath = 'Software OATH token'; hardwareoath = 'Hardware OATH token'; x509certificate = 'Certificate-based authentication'; qrcodepin = 'QR code'; password = 'Password'; federatedidentitycredential = 'Federated identity credential' }
        $targetIds = @(foreach ($config in $configs) {
            foreach ($target in @(@(Get-CAInvProperty $config 'includeTargets' @()) + @(Get-CAInvProperty $config 'excludeTargets' @()))) {
                $targetId = [string](Get-CAInvProperty $target 'id' '')
                if ($targetId -and $targetId -ne 'all_users') { $targetId }
            }
        })
        $names = Resolve-CAInvName -Id $targetIds
        $rows = @(foreach ($config in $configs) {
            $id = [string](Get-CAInvProperty $config 'id' '')
            $key = $id.ToLowerInvariant()
            $method = if ([string](Get-CAInvProperty $config '@odata.type' '') -like '*externalAuthenticationMethodConfiguration') { "External MFA: $(Get-CAInvProperty $config 'displayName' 'without a name')" } elseif ($labels.ContainsKey($key)) { $labels[$key] } else { $id -creplace '([a-z0-9])([A-Z])', '$1 $2' }
            $on = (Get-CAInvProperty $config 'state' '') -eq 'enabled'
            $include = @(foreach ($target in @(Get-CAInvProperty $config 'includeTargets' @())) {
                $targetId = [string](Get-CAInvProperty $target 'id' '')
                if ($targetId -eq 'all_users') { 'All users' } elseif ($names[$targetId] -and $names[$targetId] -ne $targetId) { $names[$targetId] } else { 'a group' }
            })
            $exclude = @(foreach ($target in @(Get-CAInvProperty $config 'excludeTargets' @())) {
                $targetId = [string](Get-CAInvProperty $target 'id' '')
                if ($names[$targetId] -and $names[$targetId] -ne $targetId) { $names[$targetId] } else { 'a group' }
            })
            $targets = if (-not $on) { '-' } elseif ($include.Count -eq 0) { 'No one' } else { $include -join ', ' }
            $excluded = if ($on -and $exclude.Count -gt 0) { $exclude -join ', ' } else { '-' }
            [pscustomobject]@{ Method = $method; Status = $(if ($on) { 'On' } else { 'Off' }); Targets = $targets; Excluded = $excluded }
        })
        $evidence = @(foreach ($config in $configs) {
            $copy = [ordered]@{}
            if ($config -is [System.Collections.IDictionary]) {
                foreach ($name in $config.Keys) { if ($name -notlike '@odata*') { $copy[[string]$name] = $config[$name] } }
            }
            else {
                foreach ($property in $config.PSObject.Properties) { if ($property.Name -notlike '@odata*') { $copy[$property.Name] = $property.Value } }
            }
            [pscustomobject]$copy
        })
        # Password is the first factor, not a method an admin chooses to offer, so it is listed but not counted.
        $countable = @($rows | Where-Object { $_.Method -ne 'Password' })
        $onCount = @($countable | Where-Object { $_.Status -eq 'On' }).Count
        $facts = [ordered]@{ 'Legacy policies' = "Migration from the legacy MFA and SSPR policies is $migrationText." }
        if ($countable.Count -lt $rows.Count) { $facts['Not counted'] = 'Password is listed in the table, but not counted.' }
        $raw = [pscustomobject]@{ policyMigrationState = $migration; authenticationMethodConfigurations = $evidence }
        $summary = "$onCount of $(Format-CAInvCount $countable.Count 'authentication method') $(if ($onCount -eq 1) { 'is' } else { 'are' }) on, $($countable.Count - $onCount) off."
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -MaxRows 30 -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-05` shows per method how many people registered and used it.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The authentication methods policy could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so each method and its targeting can be listed.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
