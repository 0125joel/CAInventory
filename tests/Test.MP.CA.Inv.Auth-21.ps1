function Test-MpCAInvAuth21 {
    [MaesterTest(Id='MP.CA.Inv.Auth-21',Title='SMS and voice calls are off as authentication methods',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1111',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $configs = @(Get-CAInvProperty $policy[0] 'authenticationMethodConfigurations' @())
        $migration = [string](Get-CAInvProperty $policy[0] 'policyMigrationState' '')
        $migrationText = switch ($migration.ToLowerInvariant()) {
            'migrationcomplete' { 'complete' }
            'migrationinprogress' { 'in progress' }
            'premigration' { 'not started' }
            default { 'unknown' }
        }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Auth-21'

        # Graph names the configurations Sms and Voice. The match ignores case, so a differently cased id still counts.
        $found = @(foreach ($method in @(@{ Key = 'Sms'; Label = 'SMS' }, @{ Key = 'Voice'; Label = 'Voice call' })) {
            $hits = @($configs | Where-Object { ([string](Get-CAInvProperty $_ 'id' '')) -ieq $method.Key })
            [pscustomobject]@{ Key = $method.Key; Label = $method.Label; Config = $(if ($hits.Count -eq 1) { $hits[0] }) }
        })
        $targetIds = @(foreach ($item in $found) {
            foreach ($target in @(Get-CAInvProperty $item.Config 'includeTargets' @())) {
                $targetId = [string](Get-CAInvProperty $target 'id' '')
                if ($targetId -and $targetId -ne 'all_users') { $targetId }
            }
        })
        $names = if ($targetIds.Count -gt 0) { Resolve-CAInvName -Id $targetIds } else { @{} }

        # The state decides on or off. Anything else, or a missing configuration, is not known: the answer does not say.
        $status = @(foreach ($item in $found) {
            $raw = ([string](Get-CAInvProperty $item.Config 'state' '')).ToLowerInvariant()
            $known = $raw -in 'enabled', 'disabled'
            $on = $raw -eq 'enabled'
            $isAccepted = $accepted.Names.Contains($item.Key)
            $stateText = if (-not $known) { 'Not known' } elseif (-not $on) { 'Off' } elseif ($isAccepted) { 'On, accepted' } else { 'On' }
            # A method that is on with no target is on for no one, so it says so instead of showing an empty cell.
            $forWhom = if (-not $on) { '-' } else {
                $parts = @(foreach ($target in @(Get-CAInvProperty $item.Config 'includeTargets' @())) {
                    $targetId = [string](Get-CAInvProperty $target 'id' '')
                    if ($targetId -eq 'all_users') { 'All users' } elseif ($names[$targetId] -and $names[$targetId] -ne $targetId) { $names[$targetId] } else { 'a group' }
                })
                if ($parts.Count -eq 0) { 'No one' } else { "$($parts -join ', ')$(if (@(Get-CAInvProperty $item.Config 'excludeTargets' @()).Count -gt 0) { ', with exclusions' })" }
            }
            # Telephony provider: the telecom settings decide the column. Evaluation mode does not send codes through the provider yet.
            $telecom = Get-CAInvProperty $item.Config 'telecomProviderSettings' $null
            $evaluation = [bool](Get-CAInvProperty $telecom 'isEvaluationModeEnabled' $false)
            $url = [string](Get-CAInvProperty $telecom 'url' '')
            $provider = if (-not $telecom) { 'No' } elseif ($evaluation) { 'Evaluation only' } elseif ($url) { 'Yes' } else { 'No' }
            [pscustomobject]@{ Key = $item.Key; Method = $item.Label; Known = $known; On = $on; Accepted = $isAccepted; State = $stateText; 'For whom' = $forWhom; 'Telephony provider' = $provider }
        })
        $table = @($status | ForEach-Object { [pscustomobject]@{ Method = $_.Method; State = $_.State; 'For whom' = $_.'For whom'; 'Telephony provider' = $_.'Telephony provider' } })

        $unaccepted = @($status | Where-Object { $_.On -and -not $_.Accepted })
        $unknown = @($status | Where-Object { -not $_.Known })
        $acceptedOn = @($status | Where-Object { $_.On -and $_.Accepted })

        $facts = [ordered]@{ 'Old policies' = "The migration from the legacy MFA and SSPR policies is $migrationText." }
        $note = ([string]$accepted.Note).Trim()
        if ($note) { $facts['Accepted findings'] = $note }
        $raw = [pscustomobject]@{ policyMigrationState = $migration; authenticationMethodConfigurations = @($found.Config | Where-Object { $_ }) }

        # Order: an on method that is not accepted decides first; then a state that is not known; then the old policies.
        if ($unaccepted.Count -gt 0) {
            $onNames = $unaccepted.Method -join ' and '
            $entries = ($unaccepted | ForEach-Object { '`MP.CA.Inv.Auth-21|{0}=yyyy-MM-dd`' -f $_.Key }) -join ' and/or '
            $fix = Format-CAInvFix -Goal "turn off $onNames." -Steps @(
                "See with ``MP.CA.Inv.Auth-05`` who still uses $onNames."
                'Let them register a passkey at https://aka.ms/mysecurityinfo.'
                "Check ``MP.CA.Inv.Auth-12`` and ``MP.CA.Inv.Emergency-07`` so that no administrator depends on $onNames."
                "Set $onNames to **Off** under **Entra ID** > **Authentication methods** > **Policies**."
                "Does a regulation or your work really need it? Then set up a telephony provider, and add $entries to ``CAInventory.AcceptedFindings``. It is valid for 365 days."
            ) -WatchOut 'A user who has only SMS or voice cannot do MFA after you turn it off. Register a passkey for that user first.' -Link ([ordered]@{ 'Retirement of SMS and voice' = 'https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement' })
            return Complete-CAInvTest -Passed $false -Summary "$onNames $(if ($unaccepted.Count -eq 1) { 'is' } else { 'are' }) on as $(if ($unaccepted.Count -eq 1) { 'an authentication method' } else { 'authentication methods' }), and you did not accept that." -Table $table -Fact $facts -Expected 'SMS and voice calls are off, or the method that is on is accepted in CAInventory.AcceptedFindings.' -Evidence $raw -Fix $fix
        }
        if ($unknown.Count -gt 0) {
            $unknownNames = $unknown.Method -join ' and '
            $fix = Format-CAInvFix -Goal "let the check read the state of $unknownNames." -Steps @(
                "Go to **Entra ID** > **Authentication methods** > **Policies** and look at the state of $unknownNames."
                'Run the test again. If the state is still not shown, report it at https://github.com/0125joel/CAInventory/issues.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary "The state of $unknownNames is not known in the answer, so it cannot be judged." -Table $table -Fact $facts -Expected 'SMS and voice calls each show a state of enabled or disabled.' -Evidence $raw -Fix $fix
        }
        if ($migration.ToLowerInvariant() -ne 'migrationcomplete') {
            # Graph does not show the legacy MFA and SSPR policies, so an unfinished migration can still let a method work.
            $fix = Format-CAInvFix -Goal 'finish the migration to the authentication methods policy, so that only that policy counts.' -Steps @(
                'Finish the migration as `MP.CA.Inv.Auth-02` describes, and check which method each old policy still allows.'
                'Go to **Entra ID** > **Authentication methods** > **Policies** > **Manage migration** and set **Migration Complete** when the new policy decides.'
            ) -Link ([ordered]@{ 'Migrate to the Authentication methods policy' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-methods-manage' })
            return Complete-CAInvTest -Investigate -Undecided -Summary "The migration from the legacy MFA and SSPR policies is $migrationText. SMS or voice calls that are on there still work, and Graph does not show those policies." -Table $table -Fact $facts -Expected 'The migration is complete, so only the authentication methods policy counts.' -Evidence $raw -Fix $fix
        }
        if ($acceptedOn.Count -gt 0) {
            $acceptedNames = $acceptedOn.Method -join ' and '
            return Complete-CAInvTest -Passed $true -Summary "$acceptedNames $(if ($acceptedOn.Count -eq 1) { 'is' } else { 'are' }) on, and you accepted that. The migration to the authentication methods policy is complete." -Table $table -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        Complete-CAInvTest -Passed $true -Summary 'SMS and voice calls are off, and the migration to the authentication methods policy is complete.' -Table $table -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The authentication methods policy could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so SMS and voice calls can be checked.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
