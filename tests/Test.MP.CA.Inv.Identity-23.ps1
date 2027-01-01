function Test-MpCAInvIdentity23 {
    [MaesterTest(Id='MP.CA.Inv.Identity-23',Title='Authentication strength without SMS or voice for Entra-backed external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1111',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strength-external-users',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        # These four types sign in with a Microsoft Entra account, so an authentication strength applies to them.
        # Identity-21 covers B2B collaboration guests and other external users, for whom only 'Require MFA' works.
        $types = @('b2bCollaborationMember', 'b2bDirectConnectUser', 'internalGuest', 'serviceProvider')
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0)

        # B2B direct connect is closed, open or not known. A partner part that is null inherits the default part.
        $defaultError = $null
        $partnersError = $null
        $default = $null
        $partners = @()
        try { $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)[0] }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $defaultError = $_.Exception.Message
        }
        try { $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0) }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $partnersError = $_.Exception.Message
        }
        $crossError = @($defaultError, $partnersError) | Where-Object { $_ } | Select-Object -First 1
        function Get-DirectPart($Own, $Fallback, $Name) {
            $section = Get-CAInvProperty -InputObject $Own -Path $Name -Default $null
            if ($null -eq $section) { $section = Get-CAInvProperty -InputObject $Fallback -Path $Name -Default $null }
            [pscustomobject]@{
                Access  = [string](Get-CAInvProperty -InputObject $section -Path 'accessType' -Default '')
                Targets = @(@(Get-CAInvProperty -InputObject $section -Path 'targets' -Default @()) | ForEach-Object { [string]$_.target })
            }
        }
        function Get-DirectState($Own, $Fallback) {
            $users = Get-DirectPart $Own $Fallback 'usersAndGroups'
            $apps = Get-DirectPart $Own $Fallback 'applications'
            if (($users.Access -eq 'blocked' -and 'AllUsers' -in $users.Targets) -or ($apps.Access -eq 'blocked' -and 'AllApplications' -in $apps.Targets)) { return 'Closed' }
            if ($users.Access -in 'allowed', 'blocked' -and $apps.Access -in 'allowed', 'blocked') { return 'Open' }
            'NotKnown'
        }
        $defaultDirect = Get-CAInvProperty -InputObject $default -Path 'b2bDirectConnectInbound' -Default $null
        $directStates = @(Get-DirectState $defaultDirect $null)
        $directStates += @($partners | ForEach-Object { Get-DirectState (Get-CAInvProperty -InputObject $_ -Path 'b2bDirectConnectInbound' -Default $null) $defaultDirect })
        if ($partnersError) { $directStates += 'NotKnown' }
        $directState = if ('Open' -in $directStates) { 'Open' } elseif ('NotKnown' -in $directStates) { 'NotKnown' } else { 'Closed' }
        $directReason = if ($crossError) { 'the cross-tenant access settings could not be read' } else { 'a setting has a value this check does not know' }

        # Per strength: does any combination still accept SMS or voice, and can an external user meet it with the
        # methods a resource tenant offers external users (Learn: text message, voice, Authenticator push and
        # software OATH; everything else only counts when done in the home tenant and MFA trust is on)?
        $resourceTenantModes = @('password', 'sms', 'voice', 'microsoftAuthenticatorPush', 'softwareOath')
        $strengthInfo = @{}
        foreach ($strength in $strengths) {
            $combinations = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @() | ForEach-Object { , @(([string]$_ -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) })
            if ($combinations.Count -eq 0) { continue }
            $strengthInfo[[string]$strength.id] = [pscustomobject]@{
                Name          = [string]$strength.displayName
                Phone         = @($combinations | Where-Object { $_ -contains 'sms' -or $_ -contains 'voice' }).Count -gt 0
                ResourceReach = @($combinations | Where-Object { @($_ | Where-Object { $_ -notin $resourceTenantModes }).Count -eq 0 }).Count -gt 0
            }
        }
        $phoneFreeIds = @($strengthInfo.Keys | Where-Object { -not $strengthInfo[$_].Phone })

        # B2B collaboration members and local guests are user objects and are judged per user; B2B direct connect and
        # service provider users have no user object, so those types are judged as a whole.
        $policyTypes = @('b2bDirectConnectUser', 'serviceProvider')

        # Covered entries whose users depend on inbound MFA trust: direct connect always (Learn: MFA trust is
        # required for B2B direct connect), members only with a strength that no resource-tenant method meets.
        $needsTrust = [System.Collections.Generic.List[object]]::new()
        $entries = @(foreach ($entry in @(Get-CAInvGuestPolicyReach -Policies $policies -Types $policyTypes)) {
            $policy = $entry.Policy
            if (-not (Test-CAInvPolicyBlocks -Policy $policy)) {
                # A policy with another control as an OR alternative never requires MFA, so it does not count.
                if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy)) { continue }
                $id = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
                $info = if ($id) { $strengthInfo[$id] } else { $null }
                $gap = if (-not $id) { 'Require multifactor authentication, which SMS and voice still satisfy' }
                    elseif (-not $info) { 'an authentication strength that could not be read' }
                    elseif ($info.Phone) { "authentication strength '$($info.Name)', which still accepts SMS or voice" }
                    else { $null }
                if ($gap) { $entry.Gaps = @($entry.Gaps) + $gap }
                elseif (@($entry.Gaps).Count -eq 0 -and $entry.Type -eq 'b2bDirectConnectUser' -and $directState -ne 'Closed') {
                    $needsTrust.Add([pscustomobject]@{ Type = $entry.Type; Strength = $info.Name; HomeOnly = -not $info.ResourceReach })
                }
            }
            $entry
        })
        $coverage = Get-CAInvGuestMfaCoverage -Entries $entries -Types $policyTypes

        # Per user: an enabled policy on all resources that blocks, or requires a strength without SMS or voice.
        $requiring = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and
                ((Test-CAInvPolicyBlocks -Policy $_) -or ((Test-CAInvPolicyRequiresMfa -Policy $_) -and [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '') -in $phoneFreeIds)) -and
                (Get-CAInvPolicyTarget -Policy $_).All -and -not (Get-CAInvPolicyTarget -Policy $_).LeavesOut
            })
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        # A policy for browsers or for apps counts together with one for the other, through the slices (E09).
        function Test-OnePart($Policy) {
            $types = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
            'all' -notin $types -and ('browser' -in $types) -ne ('mobileAppsAndDesktopClients' -in $types)
        }
        $parts = @($requiring | Where-Object { $_ -notin $qualifying -and (Test-OnePart $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying -and $_ -notin $parts })
        $openClient = @()
        $slices = @(if ($parts.Count -gt 0) { Get-CAInvPolicySlice -Policies @($qualifying + $parts) -ClientApp -Missing ([ref]$openClient) })
        $externals = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationMember', 'internalGuest')
        $userCoverage = Get-CAInvUserCoverage -Policies $qualifying -Slices $slices -Users $externals -Narrowed $narrowed -GuestTypeColumn
        foreach ($user in @($externals | Where-Object { (Get-CAInvUserGuestType -User $_) -eq 'b2bCollaborationMember' })) {
            $policy = $userCoverage.FirstCover[[string]$user.id]
            if (-not $policy -or (Test-CAInvPolicyBlocks -Policy $policy)) { continue }
            $info = $strengthInfo[[string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')]
            if ($info -and -not $info.ResourceReach -and -not @($needsTrust | Where-Object { $_.Type -eq 'b2bCollaborationMember' -and $_.Strength -eq $info.Name }).Count) { $needsTrust.Add([pscustomobject]@{ Type = 'b2bCollaborationMember'; Strength = $info.Name; HomeOnly = $true }) }
        }

        # Without inbound MFA trust these users cannot meet the requirement and are blocked. That is not an MFA
        # gap, so it is a note and never fails the check.
        $notes = @{}
        if ($needsTrust.Count -gt 0) {
            $trust = if ($crossError) { 'Whether you trust MFA from other tenants could not be read; users from tenants you do not trust are blocked.' }
                elseif ((Get-CAInvProperty -InputObject $default -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true) { $null }
                else {
                    $trusted = @($partners | Where-Object { (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true }).Count
                    "MFA trust is off by default and on for $(Format-CAInvCount $trusted 'partner organization' 'partner organizations'), so users from tenants you do not trust are blocked."
                }
            if ($trust) {
                foreach ($type in @($needsTrust.Type | Select-Object -Unique)) {
                    $mine = @($needsTrust | Where-Object Type -eq $type)
                    $why = if ($type -eq 'b2bDirectConnectUser') { 'B2B direct connect users always do MFA in their home tenant.' }
                        else { "$((@($mine.Strength | Select-Object -Unique) | ForEach-Object { "'$_'" }) -join ', ') only $(if (@($mine.Strength | Select-Object -Unique).Count -eq 1) { 'accepts' } else { 'accept' }) methods done in the user's home tenant." }
                    $notes[$type] = "$why $trust"
                }
            }
        }

        $typeRows = @(Get-CAInvGuestTypeRow -Types $types -PolicyTypes $policyTypes -Coverage $coverage -UserCoverage $userCoverage -Users $externals)
        $directRow = $null
        $directUnknown = $directState -eq 'NotKnown' -and $coverage.Full['b2bDirectConnectUser'].Count -eq 0
        if ($directState -eq 'Closed') { $directRow = [pscustomobject]@{ 'Guest type' = (Get-CAInvGuestTypeNames)['b2bDirectConnectUser']; User = 'No user objects; judged per guest type'; Result = 'Closed'; Why = 'B2B direct connect is closed, nobody can use it' } }
        elseif ($directUnknown) { $directRow = [pscustomobject]@{ 'Guest type' = (Get-CAInvGuestTypeNames)['b2bDirectConnectUser']; User = 'No user objects; judged per guest type'; Result = 'Not measured'; Why = "Not known: $directReason" } }
        if ($directRow) { $typeRows = @($typeRows | ForEach-Object { if ($_.'Guest type' -eq $directRow.'Guest type') { $directRow } else { $_ } }) }
        $rows = $typeRows + @(Get-CAInvGuestCoverageRow -Coverage $userCoverage)
        $used = @(@($coverage.Used) + @($userCoverage.FirstCover.Values) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique)
        # Only the halves that reach a user who is covered count, as Identity-22 does ($together); a half for others does not (brief B5b).
        $coveredUsers = @($externals | Where-Object { $userCoverage.FirstCover.ContainsKey([string]$_.id) })
        if ($coveredUsers.Count -gt 0 -and $parts.Count -gt 0) { $used = @(@($used) + @((Get-CAInvUserOverlap -First $parts -Second $parts -Users $coveredUsers).FirstPolicies) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique) }
        # A closed or unknown direct connect is no proven gap; only an open one without a policy is.
        $missing = @($policyTypes | Where-Object { $coverage.Full[$_].Count -eq 0 -and -not ($_ -eq 'b2bDirectConnectUser' -and $directState -ne 'Open') })
        $expected = 'Every enabled B2B collaboration member and local guest, and all B2B direct connect and service provider users, need an authentication strength without SMS or voice, or are blocked, on all resources at every sign-in.'
        $view = Get-CAInvGuestMfaPolicyRow -Policies $policies -Used $used -GuestType $types -ClientPart $parts -PhoneFree -StrengthIds $phoneFreeIds
        # A half that reaches none of the users and names none of these guest types is not counted for them, whichever group it names.
        $reachingParts = @((Get-CAInvUserOverlap -First $parts -Second $parts -Users $externals).FirstPolicies)
        for ($i = 0; $i -lt $view.Rows.Count; $i++) {
            if ($view.Policies[$i] -in $parts -and $view.Policies[$i] -notin $reachingParts -and $view.Policies[$i] -notin $coverage.Used -and [string]$view.Rows[$i].Counted -like 'Yes*') {
                # A group, role or tenant that cannot be read leaves open whom the half reaches.
                $unreadHalf = (Get-CAInvUserOverlap -First @($view.Policies[$i]) -Second @($view.Policies[$i]) -Users $externals).Unread -gt 0
                $view.Rows[$i].Counted = if ($unreadHalf) { 'Not known, a group, role or tenant could not be read' } else { 'No, does not include these external users' }
            }
        }
        $facts = Get-CAInvGuestCoverageFact -Coverage $userCoverage
        if ($directUnknown) { $facts['Not measured'] = "B2B direct connect: it is not known whether it is open, because $directReason." }
        if ($view.Rows.Count -eq 0) { $facts['Policies'] = 'No policy requires MFA for these external users.' }
        foreach ($type in @($notes.Keys | Sort-Object { $types.IndexOf($_) })) { $facts["May be blocked, $((Get-CAInvGuestTypeNames)[$type])"] = $notes[$type] }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $view.Policies); authenticationStrengths = $strengths; users = @(Get-CAInvGuestEvidenceUser $externals); coverage = @($userCoverage.Evidence) })
        $common = @{ PolicyTable = $view.Rows; Table = $rows; MaxRows = 60; Fact = $facts; Evidence = $evidence }
        $gone = if ($userCoverage.Gone.Count -gt 0) { " $(Format-CAInvCount $userCoverage.Gone.Count 'group') in a policy no longer $(if ($userCoverage.Gone.Count -eq 1) { 'exists' } else { 'exist' })." } else { '' }
        $noteText = if ($notes.Count -gt 0) { ' Some may be blocked instead: see below.' } else { '' }
        # Nobody is a B2B collaboration member or local guest: nobody is left uncovered, and the other types are covered (E23).
        if ($missing.Count -eq 0 -and ($userCoverage.Verdict -eq 'Passed' -or ($userCoverage.Verdict -eq 'Skipped' -and $userCoverage.Total -eq 0)) -and -not $directUnknown) {
            $passedLead = if ($userCoverage.Total -eq 0) { 'There is no B2B collaboration member or local guest, and the other external user types need MFA without SMS or voice' }
                elseif ($directState -eq 'Closed') { 'B2B direct connect is closed, and the other three external user types need MFA without SMS or voice' } else { 'All four external user types need MFA without SMS or voice' }
            return Complete-CAInvTest -Passed $true -Summary "$passedLead, through $(Format-CAInvCount $used.Count 'policy' 'policies').$noteText$gone" -AffectedObjects $used -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
        }
        $affected = @(@($used) + @($qualifying) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique)
        if ($affected.Count -eq 0) { $affected = @($view.Policies) }
        if ($missing.Count -eq 0 -and $userCoverage.Verdict -ne 'Failed' -and ($userCoverage.Verdict -eq 'Skipped' -or $directUnknown)) {
            $userSkip = if ($userCoverage.Verdict -ne 'Skipped') { '' }
                elseif ($userCoverage.Total -eq 0) { 'Not measured: there is no B2B collaboration member or local guest to judge.' }
                elseif ($userCoverage.Unknown.Count -gt 0) {
                    $what = @($userCoverage.Unknown | ForEach-Object { $_.Unknown.Via } | Select-Object -Unique | ForEach-Object { switch ($_) { 'group' { 'group members' } 'tenant' { 'the home tenant' } 'application' { 'part of an excluded application' } default { 'role data' } } }) -join ' and '
                    "Not measured: for $(Format-CAInvCount $userCoverage.Unknown.Count 'user') $what could not be read."
                }
                else { "Not measured: $(Format-CAInvCount $userCoverage.Uncovered.Count 'user') without a policy $(if ($userCoverage.Uncovered.Count -eq 1) { 'is a Global Administrator' } else { 'are Global Administrators' }), and no emergency accounts are configured." }
            $directText = if ($directUnknown) { "Not measured: whether B2B direct connect is open is not known, because $directReason." } else { '' }
            $summary = "$userSkip $directText".Trim()
            $skipFix = if ($directUnknown) { if ($crossError) { Get-CAInvReadFix -Permission $permission } else { Format-CAInvFix -Goal 'show whether B2B direct connect is open or closed.' -Steps @('Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** and check **B2B direct connect** under **Default settings** and for each partner organization.') -Link $link } }
                else { Get-CAInvCoverageSkipFix -Coverage $userCoverage -Permission $permission }
            return Complete-CAInvTest -Investigate -Undecided -Summary $summary -Fix $skipFix @common
        }
        $guestText = if ($userCoverage.Verdict -eq 'Failed') { "$($userCoverage.Uncovered.Count) of $(Format-CAInvCount $userCoverage.Total 'member or local guest' 'members and local guests') can use SMS, voice or no MFA." }
            elseif ($userCoverage.Verdict -eq 'Skipped' -and $userCoverage.Total -gt 0) { 'Coverage of members and local guests is not fully measured.' } else { '' }
        $typeText = if ($missing.Count -gt 0) { "$(Format-CAInvGuestTypeList $missing) are not fully covered." } else { '' }

        $link = [ordered]@{ 'Require authentication strength for external users' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-guests-mfa-strength' }
        # Learn (authentication strength for external users): passkeys, Windows Hello, certificates and phone sign-in count only in the home tenant.
        $trustNote = 'Without MFA trust, **Passwordless MFA** and **Phishing-resistant MFA** block external users. A custom strength (**Authentication methods** > **Authentication strengths**) with password and Authenticator push or software OATH works without trust, except for B2B direct connect.'
        $trustStep = 'Set MFA trust first: under **Entra ID** > **External Identities** > **Cross-tenant access settings**, accept MFA from the tenants you trust.'
        # External users are never added to a policy that blocks, also not to one that only needs to be switched on.
        $counted = @($qualifying) + @(if ($openClient.Count -eq 0) { $parts })
        $writable = @($counted | Where-Object { -not (Test-CAInvPolicyBlocks -Policy $_) })
        $blocking = @($view.Policies | Where-Object { Test-CAInvPolicyBlocks -Policy $_ } | ForEach-Object displayName)
        $ready = @($view.Ready | Where-Object { $_ -notin $blocking })
        $watch = @($trustNote) + @(Get-CAInvCoverageWatchOut -Coverage $userCoverage)
        # The client app text and step only when the halves themselves reach every user, and every open type apart from the
        # client app part. A half for others, or one that reaches only some users, is not described as covering them (brief B1).
        $clientGap = 'only some client apps, such as legacy clients'
        $halfTypes = @($entries | Where-Object { $_.Policy -in $parts -and @($_.Gaps | Where-Object { $_ -ne $clientGap }).Count -eq 0 } | ForEach-Object Type)
        $halfCoverage = Get-CAInvUserCoverage -Policies @($qualifying + $parts) -Users $externals
        $halvesReach = ($halfCoverage.Verdict -eq 'Passed' -or $halfCoverage.Total -eq 0) -and @($missing | Where-Object { $_ -notin $halfTypes }).Count -eq 0
        $clientText = ''
        if ($openClient.Count -gt 0 -and $halvesReach) {
            $openApps = if ('apps' -in $openClient) { 'Mobile apps and desktop clients' } else { 'Browser' }
            $doneApps = if ('apps' -in $openClient) { 'browsers' } else { 'mobile apps and desktop clients' }
            $clientText = "These external users need MFA without SMS or voice only in $doneApps. "
            $clientSetting = "Client apps: $openApps"
        }
        if ($writable.Count -eq 0) {
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that requires MFA without SMS or voice for these external users.' -Narrowed $view.Narrowed -Ready $ready -First $trustStep -WatchOut $watch -Link $link -Settings ([ordered]@{
                    'Users, include'   = 'Guest or external users: B2B collaboration member users, B2B direct connect users, Local guest users and Service provider users, all external organizations'
                    'Target resources' = 'All resources, without exclusions'
                    'Conditions'       = $(if ($openClient.Count -gt 0 -and $halvesReach) { $clientSetting } else { 'None' })
                    'Grant'            = 'Require authentication strength: a custom strength with password and Authenticator push or software OATH, or Passwordless MFA or Phishing-resistant MFA with MFA trust'
                })
        }
        else {
            $steps = @(if ($userCoverage.Verdict -eq 'Failed') { Get-CAInvCoverageStep -Coverage $userCoverage -Policies $counted -Guest -Permission $permission -Ready $(if ($missing.Count -eq 0) { $ready }) })
            if ($missing.Count -gt 0) {
                # A narrowed policy stays as it is, a block is never widened, and a policy that also holds employees is not changed for guests.
                # MP.CA.Inv.Identity-21 needs plain MFA for these types: a strength does not reach a guest without an Entra account.
                function Test-HoldsOtherGuest($Policy) {
                    @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @()) -contains 'GuestsOrExternalUsers' -or
                    [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '') -match 'b2bCollaborationGuest|otherExternalUser'
                }
                # Only a complete policy is named for the other types; a half is not (brief B3).
                $forGuests = @($writable | Where-Object { $_ -in $qualifying -and (Test-CAInvPolicyOnlyGuests $_) })
                # A half whose only gap is its client app is not a place to add a type that it already has.
                $partial = @($entries | Where-Object { $_.Type -in $missing -and (Test-CAInvPolicyOnlyGuests $_.Policy) -and -not (Test-HoldsOtherGuest $_.Policy) -and @($_.Gaps | Where-Object { $_ -ne $clientGap }).Count -gt 0 -and -not (Test-CAInvPolicyBlocks -Policy $_.Policy) -and @(Get-CAInvPolicyNarrowing -Policy $_.Policy).Count -eq 0 } | ForEach-Object { [string]$_.Policy.displayName })
                $typeStep = if ($partial.Count -gt 0) { "Open $(Format-CAInvFixName $partial) and fix what the column Why names: all resources, all external organizations, a strength without SMS or voice." }
                elseif ($forGuests.Count -gt 0) { "Open $(Format-CAInvFixName @($forGuests | ForEach-Object displayName | Select-Object -First 1)). Under **Users** > **Include** > **Guest or external users**, add **$(Format-CAInvGuestTypeList $missing)** for all external organizations." }
                else { "Create a separate policy for **$(Format-CAInvGuestTypeList $missing)**, all external organizations: all resources, a strength without SMS or voice. Start in **Report-only**, then set it to **On**." }
                if ($ready.Count -gt 0) { $typeStep = "Does $(Format-CAInvFixName $ready) cover the open users and **$(Format-CAInvGuestTypeList $missing)**? Check its impact in **Report-only** and set it to **On**. If not: $($typeStep.Substring(0, 1).ToLower())$($typeStep.Substring(1))" }
                $steps += $typeStep
            }
            $homeOnly = @($writable | Where-Object { $info = $strengthInfo[[string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '')]; $info -and -not $info.ResourceReach })
            if ($homeOnly.Count -gt 0 -or 'b2bDirectConnectUser' -in $missing) { $steps = @($trustStep) + @($steps) }
            if ($userCoverage.Verdict -ne 'Failed') { $steps += 'Check with **What If** for one of these users that the policy applies.' }
            $fix = Format-CAInvFix -Goal 'bring the external users in the table under a policy with a strength without SMS or voice.' -Steps $steps -WatchOut @($watch | Where-Object { $userCoverage.Verdict -ne 'Failed' -or $_ -notlike '*may be*emergency account*' }) -Link $link
        }
        Complete-CAInvTest -Passed $false -Summary "$clientText$guestText $typeText$noteText$gone".Trim() -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "External user authentication strength could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
