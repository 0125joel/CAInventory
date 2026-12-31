function Test-MpCAInvAuth12 {
    [MaesterTest(Id='MP.CA.Inv.Auth-12',Title='Every administrator has a phishing-resistant method',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'Policy.Read.All', 'User.Read.All', 'GroupMember.Read.All', 'UserAuthMethod-Passkey.Read.All'
    try {
        $missing = $null
        $agents = $null
        $disabled = $null
        $users = @(Read-CAInvRegistrationReadiness -IncludeGuestAdmin -MissingAdmin ([ref]$missing) -AgentUser ([ref]$agents) -DisabledAdmin ([ref]$disabled))
        $disabled = @($disabled | Where-Object { $_ })
        $missing = @($missing | Where-Object { $_ })
        $agents = @($agents | Where-Object { $_ })
        # Without a missing row there is no administrator to judge. With one, the check goes on and says so (Investigate below).
        if ($users.Count -eq 0 -and $agents.Count -eq 0 -and $missing.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No registration report rows remain after leaving out guests that hold no admin role and synchronization accounts.' -Evidence ([pscustomobject]@{ registrationRows = 0; administratorsWithoutRow = 0 }) -Fix 'Nothing to fix: there is no user to judge.' }

        # A proven gap is an administrator with no method that counts (false). Null means not established (read error or unknown value).
        $adminGaps = @($users | Where-Object { $_.IsAdmin -and $false -eq $_.PhishingResistant })
        $adminUnknown = @($users | Where-Object { $_.IsAdmin -and $null -eq $_.PhishingResistant })
        $adminNotRead = @($adminUnknown | Where-Object { $_.PhishingResistance.State -eq 'NotRead' })
        $adminInvestigate = @($adminUnknown | Where-Object { $_.PhishingResistance.State -eq 'Investigate' })
        $otherReview = @($users | Where-Object { $_.Allowed -eq 'No' -and -not ($_.IsAdmin -and $false -eq $_.PhishingResistant) })
        $unknownOnly = @($adminUnknown | Where-Object { $_.Id -notin @($otherReview | ForEach-Object { $_.Id }) })

        # An administrator from another organization cannot register a method here (Learn), so the trust in its home tenant is shown.
        $externalGaps = @($adminGaps | Where-Object { $_.IsExternal })
        $ownGaps = @($adminGaps | Where-Object { -not $_.IsExternal })
        $trust = if ($externalGaps.Count -gt 0) { Get-CAInvHomeTenantMfaTrust -UserId @($externalGaps | ForEach-Object { $_.Id }) } else { @{} }

        $rows = @(@($adminGaps + $otherReview + $unknownOnly) | ForEach-Object {
            $gapText = @(@($_.PhishingResistance.TurnedOff) + @($_.PhishingResistance.Gaps) | ForEach-Object { "$($_.Label) ($($_.Reason))" })
            $issue = if ($_.IsAdmin -and $false -eq $_.PhishingResistant) {
                if ($_.IsExternal) { 'Administrator from another organization, cannot register a phishing-resistant method here' }
                elseif ($gapText.Count -gt 0 -and @($_.PhishingResistance.TurnedOff).Count -gt 0) { "Registered but cannot be used: $($gapText -join '; ')" }
                elseif ($gapText.Count -gt 0) { "Registered but does not count: $($gapText -join '; ')" }
                elseif ($_.GuestType -eq 'internalGuest') { 'Guest administrator with an account in this tenant, no phishing-resistant method' }
                else { 'No phishing-resistant method' }
            }
            elseif ($_.IsAdmin -and $null -eq $_.PhishingResistant) { "Phishing-resistant method not established$(if ($_.Allowed -eq 'No') { '; no registered method is allowed for MFA' })" }
            else { 'Registered for MFA, but the method is not allowed' }
            $row = [ordered]@{
                User    = $_.UserPrincipalName
                Admin   = [bool]$_.IsAdmin
                Issue   = $issue
                Methods = if (@($_.Methods).Count -gt 0) { @($_.Methods) } elseif ($_.NoRegistrationRow) { 'no registration row' } else { 'none' }
            }
            if ($externalGaps.Count -gt 0) { $row['MFA trust in home tenant'] = if ($_.IsExternal) { [string]$trust[$_.Id] } else { '' } }
            [pscustomobject]$row
        })
        $affected = @(@($adminGaps + $otherReview + $unknownOnly) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
        # Administrators without a row and agent accounts go in the same table, so a result names everyone it is about.
        $missingNames = if ($missing.Count -gt 0) { Resolve-CAInvName -Id $missing -Max 50 } else { @{} }
        $extra = @(
            foreach ($id in $missing) { [ordered]@{ User = $(if ($missingNames[[string]$id]) { [string]$missingNames[[string]$id] } else { [string]$id }); Admin = $true; Issue = 'No row in the registration report, not checked'; Methods = 'not known' } }
            foreach ($agent in $agents) { [ordered]@{ User = $agent.Name; Admin = $true; Issue = "User account of an agent with the role $($agent.Role), cannot register a method"; Methods = 'none' } }
        )
        $rows = @($rows) + @($extra | ForEach-Object { if ($externalGaps.Count -gt 0) { $_['MFA trust in home tenant'] = '' }; [pscustomobject]$_ })
        $judged = @($users | Where-Object { $_.IsAdmin -or $_.Id -in @($otherReview | ForEach-Object { $_.Id }) })
        $evidence = @([pscustomobject]@{ users = $judged; administratorsWithoutRegistrationRow = $missing; agentAccounts = $agents; homeTenantMfaTrust = $trust })
        $facts = [ordered]@{}
        if ($disabled.Count -gt 0) { $facts['Not judged'] = "$(Format-CAInvCount $disabled.Count 'disabled account holds' 'disabled accounts hold') an administrator role. The registration report leaves out disabled accounts." }
        $link = [ordered]@{ 'Enable passkeys (FIDO2)' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2' }
        $expected = 'Every administrator has a phishing-resistant method registered before a policy requires it.'

        if ($adminGaps.Count -gt 0) {
            $summary = @(
                if ($ownGaps.Count -gt 0) { "$(Format-CAInvCount $ownGaps.Count 'administrator') $(if ($ownGaps.Count -eq 1) { 'has' } else { 'have' }) no phishing-resistant method they can use." }
                if ($externalGaps.Count -gt 0) { "$(Format-CAInvCount $externalGaps.Count 'administrator') $(if ($externalGaps.Count -eq 1) { 'signs' } else { 'sign' }) in with an account of another organization and cannot register one here." }
            ) -join ' '
            $unestablished = $adminNotRead.Count + $adminInvestigate.Count
            if ($unestablished -gt 0) { $facts['Not established'] = "For $(Format-CAInvCount $unestablished 'other administrator') in the table, a method could not be established." }
            if ($externalGaps.Count -gt 0) {
                $facts['Other organization'] = 'A policy lets such an account in only with a method from its home tenant, and only when you trust the MFA of that tenant.'
                $expected += ' For an administrator from another organization: remove the role, or give the person an administrator account in this tenant.'
            }

            $gaps = @($ownGaps | ForEach-Object { $user = $_; foreach ($gap in @(@($_.PhishingResistance.TurnedOff) + @($_.PhishingResistance.Gaps) | Where-Object { $_ })) { [pscustomobject]@{ User = $user.UserPrincipalName; Label = $gap.Label; Reason = [string]$gap.Reason } } })
            $plain = @($ownGaps | Where-Object { @(@($_.PhishingResistance.TurnedOff) + @($_.PhishingResistance.Gaps) | Where-Object { $_ }).Count -eq 0 })
            $keys = @($gaps | Where-Object { $_.Reason -match 'key restrictions' })
            $profiled = @($gaps | Where-Object { $_.Reason -match 'passkey profiles' })
            $certificate = @($gaps | Where-Object { $_.Reason -match 'single-factor' })
            $turnedOff = @($gaps | Where-Object { $_.Reason -match 'turned off' })
            $excluded = @($gaps | Where-Object { $_.Reason -match 'excluded from the method' })
            $untargeted = @($gaps | Where-Object { $_.Reason -match 'target groups' })
            if ($otherReview.Count -gt 0) { $facts['Not allowed'] = "$(Format-CAInvCount $otherReview.Count 'user has' 'users have') registered for MFA with only methods that are not allowed." }
            $policies = '**Entra ID** > **Authentication methods** > **Policies**'
            $policySteps = @(
                if ($turnedOff.Count -gt 0) { "Go to $policies, open $(Format-CAInvFixName @($turnedOff | ForEach-Object Label)) and turn it on for $(Format-CAInvFixName @($turnedOff | ForEach-Object User))." }
                if ($excluded.Count -gt 0) { "Go to $policies, open $(Format-CAInvFixName @($excluded | ForEach-Object Label)) and remove $(Format-CAInvFixName @($excluded | ForEach-Object User)) from the exclusion." }
                if ($untargeted.Count -gt 0) { "Go to $policies, open $(Format-CAInvFixName @($untargeted | ForEach-Object Label)) and include $(Format-CAInvFixName @($untargeted | ForEach-Object User))." }
                if ($profiled.Count -gt 0) { "Go to $policies > **Passkey (FIDO2)** > **Configure** and allow this passkey type in the profile of $(Format-CAInvFixName @($profiled | ForEach-Object User)), or let them register a type that is allowed." }
                if ($keys.Count -gt 0) { "Give $(Format-CAInvFixName @($keys | ForEach-Object User)) a key that is allowed, or change the key restrictions: add the model to an Allow list, or take it off a Block list." }
            )
            $otherSteps = @($plain.Count, $otherReview.Count, $certificate.Count, $externalGaps.Count, $agents.Count | Where-Object { $_ -gt 0 }).Count
            # At most six steps: with many causes the methods policy gets one step and the table names the reasons.
            if ($policySteps.Count + $otherSteps -gt 6) { $policySteps = @("Go to $policies and solve the reason that the table names for $(Format-CAInvFixName @(@($turnedOff + $excluded + $untargeted + $profiled + $keys) | ForEach-Object User)).") }
            $steps = @(
                if ($plain.Count -gt 0) { "Let $(Format-CAInvFixName @($plain | ForEach-Object UserPrincipalName)) register a passkey, security key or Windows Hello for Business at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo). Use a Temporary Access Pass for someone who cannot sign in strongly yet." }
                $policySteps
                if ($otherReview.Count -gt 0) { "Let the users marked **the method is not allowed** register another method at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo), or allow theirs under $policies." }
                if ($certificate.Count -gt 0) { "Give $(Format-CAInvFixName @($certificate | ForEach-Object User)) a passkey. Or, only when a PIN or biometric protects the key, make the certificate multifactor under **Certificate-based authentication** > **Configure**." }
                if ($externalGaps.Count -gt 0) { "Remove the role of $(Format-CAInvFixName @($externalGaps | ForEach-Object UserPrincipalName)) under **Entra ID** > **Roles & admins**, or give the person an administrator account in this tenant." }
                if ($agents.Count -gt 0) { "Remove the role of the agent account $(Format-CAInvFixName @($agents | ForEach-Object Name)), unless the agent really needs it. It cannot register a method." }
            )
            $watch = @(
                'Do this before you turn on a policy that requires a phishing-resistant method. It locks out an administrator without one.'
                if ($missing.Count -gt 0) { "$(Format-CAInvCount $missing.Count 'administrator') in the table has no registration row yet. Run the test again later." }
            )
            $fix = Format-CAInvFix -Goal 'give every administrator in the table a phishing-resistant method they can use, or remove the role.' -Steps $steps -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }

        # Package 5 (ZT 21782, rule 3): every administrator needs a registration row. A missing row is not a pass.
        if ($missing.Count -gt 0) {
            # The rollout page shows only this conclusion, so it keeps the first names.
            $first = @($missing | Select-Object -First 3 | ForEach-Object { [string]$missingNames[[string]$_] } | Where-Object { $_ }) -join ', '
            $named = if ($first) { " Not checked: $first$(if ($missing.Count -gt 3) { " and $($missing.Count - 3) more" })." } else { '' }
            $fix = Format-CAInvFix -Goal 'let the registration report catch up with the administrators in the table.' -Steps @('The report runs behind. Run the test again later.')
            return Complete-CAInvTest -Investigate -Undecided -Summary "$(Format-CAInvCount $missing.Count 'administrator') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no row in the registration report, so a phishing-resistant method could not be checked.$named" -Table $rows -Fact $facts -Evidence $evidence -Fix $fix
        }

        # Not established: the reason comes first; an unknown value or a certificate rule is judged by a person.
        if ($adminNotRead.Count -gt 0) {
            $reason = [string]$adminNotRead[0].PhishingResistance.Reason
            $facts['Reason'] = $reason
            $fix = if ($reason -match 'may have been converted') {
                Format-CAInvFix -Goal 'find out whether the accounts in the table still belong to another organization.' -Steps @(
                    'Go to **Entra ID** > **Users** and open the administrator.'
                    'Check whether the account was converted to an internal user and has a phishing-resistant method under **Authentication methods**.'
                    'The check cannot confirm this itself. Record the outcome in your own documentation.'
                )
            }
            else { Get-CAInvReadFix -Permission $permission }
            return Complete-CAInvTest -Investigate -Undecided -Summary "For $(Format-CAInvCount $adminNotRead.Count 'administrator') the phishing-resistant methods are not established." -Table $rows -Fact $facts -Evidence $evidence -Fix $fix
        }
        if ($adminInvestigate.Count -gt 0) {
            $detail = @{}
            foreach ($user in $adminInvestigate) {
                $values = @($user.PhishingResistance.UnknownValues)
                $parts = @()
                if ($values.Count -gt 0) { $parts += "unknown value(s) $($values -join ', ')" }
                if (@($user.PhishingResistance.Rules).Count -gt 0) { $parts += 'a certificate whose rules decide per certificate' }
                $detail[[string]$user.UserPrincipalName] = $parts -join ' and '
            }
            foreach ($row in $rows) { if ($detail[[string]$row.User]) { $row.Issue = "Phishing-resistant method not established: $($detail[[string]$row.User])" } }
            $fix = Format-CAInvFix -Goal 'decide whether the administrators in the table have a method that is phishing-resistant.' -Steps @(
                "Go to **Entra ID** > **Users**, open $(Format-CAInvFixName @($adminInvestigate | ForEach-Object UserPrincipalName)) and look at **Authentication methods**."
                'For a certificate, look under **Authentication methods** > **Certificate-based authentication** > **Configure** which strength this certificate gets.'
                'It is fine when the method is a passkey, Windows Hello for Business or a multifactor certificate.'
                'If it is not, let the person register a passkey at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo).'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "Phishing-resistant method not established for $(Format-CAInvCount $adminInvestigate.Count 'administrator'). Check in the Entra admin center whether the method counts." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }

        if ($agents.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'decide whether each agent account in the table needs its directory role.' -Steps @(
                'Go to **Entra ID** > **Roles & admins** and open the role in the table.'
                "Check why $(Format-CAInvFixName @($agents | ForEach-Object Name)) holds it. It is fine only when the agent really needs it."
                'If not, remove the assignment.'
            )
            return Complete-CAInvTest -Investigate -Summary "No other administrator has a proven gap. $(Format-CAInvCount $agents.Count 'user account of an agent holds' 'user accounts of agents hold') a directory role." -Table $rows -Fact $facts -Expected 'No user account of an agent holds a directory role it does not need.' -AffectedObjects @($agents | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }

        # Only a disabled account, a synchronization account or an app holds a role: there is no administrator to judge.
        if (@($users | Where-Object IsAdmin).Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No enabled user with an administrator role is in the registration report, so there is no administrator to judge.' -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix: there is no administrator to judge.' }
        $otherNote = if ($otherReview.Count -gt 0) { " $(Format-CAInvCount $otherReview.Count 'user has' 'users have') registered for MFA with only methods that are not allowed." } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Every administrator has a phishing-resistant method.$otherNote" -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration review could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
