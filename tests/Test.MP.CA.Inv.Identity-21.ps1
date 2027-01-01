function Test-MpCAInvIdentity21 {
    [MaesterTest(Id='MP.CA.Inv.Identity-21',Title='Require MFA for B2B collaboration guests and other external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-guests-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # These two types include guests who sign in with a Microsoft account, Google, SAML/WS-Fed or an email
        # one-time passcode, or not through Entra ID at all. An authentication strength does not apply to them;
        # Microsoft names the 'Require MFA' grant control. Identity-23 covers the four Entra-backed types.
        $types = @('b2bCollaborationGuest', 'otherExternalUser')
        # B2B collaboration guests are user objects and are judged per user; other external users have no user
        # object, so that type is judged as a whole.
        $policyTypes = @('otherExternalUser')
        $entries = @(foreach ($entry in @(Get-CAInvGuestPolicyReach -Policies $policies -Types $policyTypes)) {
            $policy = $entry.Policy
            if (-not (Test-CAInvPolicyBlocks -Policy $policy)) {
                if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy)) { continue }
                if (@(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @()) -notcontains 'mfa') {
                    $entry.Gaps = @($entry.Gaps) + 'authentication strength does not count'
                }
            }
            $entry
        })
        $coverage = Get-CAInvGuestMfaCoverage -Entries $entries -Types $policyTypes

        # Per user: an enabled policy on all resources with 'Require multifactor authentication' or a block.
        $requiring = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and
                ((Test-CAInvPolicyBlocks -Policy $_) -or ((Test-CAInvPolicyRequiresMfa -Policy $_) -and @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @()) -contains 'mfa')) -and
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
        $guests = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest')
        $userCoverage = Get-CAInvUserCoverage -Policies $qualifying -Slices $slices -Users $guests -Narrowed $narrowed -GuestTypeColumn

        $typeRows = @(Get-CAInvGuestTypeRow -Types $types -PolicyTypes $policyTypes -Coverage $coverage -UserCoverage $userCoverage -Users $guests)
        $rows = $typeRows + @(Get-CAInvGuestCoverageRow -Coverage $userCoverage)
        $used = @(@($coverage.Used) + @($userCoverage.FirstCover.Values) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique)
        # Only the halves that reach a guest who is covered count, as Identity-22 does ($together); a half for employees does not (brief B5b).
        $coveredGuests = @($guests | Where-Object { $userCoverage.FirstCover.ContainsKey([string]$_.id) })
        if ($coveredGuests.Count -gt 0 -and $parts.Count -gt 0) { $used = @(@($used) + @((Get-CAInvUserOverlap -First $parts -Second $parts -Users $coveredGuests).FirstPolicies) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique) }
        $missing = @($policyTypes | Where-Object { $coverage.Full[$_].Count -eq 0 })
        $expected = 'Every enabled B2B collaboration guest and every other external user must do MFA on all resources at every sign-in, through Require multifactor authentication or a block. An authentication strength does not count for them.'
        $view = Get-CAInvGuestMfaPolicyRow -Policies $policies -Used $used -GuestType $types -ClientPart $parts
        # A half that reaches none of the guests and names none of these guest types is not counted for them, whichever group it names.
        $reachingParts = @((Get-CAInvUserOverlap -First $parts -Second $parts -Users $guests).FirstPolicies)
        for ($i = 0; $i -lt $view.Rows.Count; $i++) {
            if ($view.Policies[$i] -in $parts -and $view.Policies[$i] -notin $reachingParts -and $view.Policies[$i] -notin $coverage.Used -and [string]$view.Rows[$i].Counted -like 'Yes*') {
                # A group, role or tenant that cannot be read leaves open whom the half reaches.
                $unreadHalf = (Get-CAInvUserOverlap -First @($view.Policies[$i]) -Second @($view.Policies[$i]) -Users $guests).Unread -gt 0
                $view.Rows[$i].Counted = if ($unreadHalf) { 'Not known, a group, role or tenant could not be read' } else { 'No, does not include these external users' }
            }
        }
        $facts = Get-CAInvGuestCoverageFact -Coverage $userCoverage
        if ($view.Rows.Count -eq 0) { $facts['Policies'] = 'No policy requires MFA for guests or other external users.' }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $view.Policies); guests = @(Get-CAInvGuestEvidenceUser $guests); coverage = @($userCoverage.Evidence) })
        $common = @{ PolicyTable = $view.Rows; Table = $rows; MaxRows = 60; Fact = $facts; Evidence = $evidence }
        $gone = if ($userCoverage.Gone.Count -gt 0) { " $(Format-CAInvCount $userCoverage.Gone.Count 'group') in a policy no longer $(if ($userCoverage.Gone.Count -eq 1) { 'exists' } else { 'exist' })." } else { '' }
        # Nobody is a B2B collaboration guest: there is nobody to cover, and the other external users are covered (E21).
        if ($guests.Count -eq 0 -and $missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'There is no B2B collaboration guest, and other external users must do MFA on all resources.' -AffectedObjects $used -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
        }
        if ($missing.Count -eq 0 -and $userCoverage.Verdict -eq 'Passed') {
            return Complete-CAInvTest -Passed $true -Summary "Guests and other external users must do MFA on all resources, through $(Format-CAInvCount $used.Count 'policy' 'policies').$gone" -AffectedObjects $used -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
        }
        $affected = @(@($used) + @($qualifying) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique)
        if ($affected.Count -eq 0) { $affected = @($view.Policies) }
        if ($missing.Count -eq 0 -and $userCoverage.Verdict -eq 'Skipped') {
            $summary = if ($userCoverage.Total -eq 0) { 'Not measured: there is no B2B collaboration guest to judge.' }
                elseif ($userCoverage.Unknown.Count -gt 0) { "Not measured: for $(Format-CAInvCount $userCoverage.Unknown.Count 'guest') something that decides the result could not be read." }
                else { "Not measured: $(Format-CAInvCount $userCoverage.Uncovered.Count 'guest') without a policy $(if ($userCoverage.Uncovered.Count -eq 1) { 'is a Global Administrator' } else { 'are Global Administrators' }), and no emergency accounts are configured." }
            return Complete-CAInvTest -Investigate -Undecided -Summary $summary -Fix (Get-CAInvCoverageSkipFix -Coverage $userCoverage -Permission $permission) @common
        }
        # Learn: an authentication strength applies only to external users who sign in with Microsoft Entra ID, so those guests do have to do MFA.
        $strengths = @($policies | Where-Object { (Test-CAInvPolicyEnabled -Policy $_) -and $_ -notin $requiring -and -not (Test-CAInvPolicyBlocks -Policy $_) -and (Test-CAInvPolicyRequiresMfa -Policy $_) -and
                (Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '') -and (Get-CAInvPolicyTarget -Policy $_).All -and -not (Get-CAInvPolicyTarget -Policy $_).LeavesOut -and @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $underStrength = if ($userCoverage.Verdict -eq 'Failed' -and $strengths.Count -gt 0) { (Get-CAInvUserCoverage -Policies $strengths -Users @($guests | Where-Object { $_.id -in @($userCoverage.Uncovered | ForEach-Object Id) })).FirstCover.Count } else { 0 }
        if ($underStrength -gt 0) { $facts['Authentication strength'] = "$(Format-CAInvCount $underStrength 'guest') $(if ($underStrength -eq 1) { 'falls' } else { 'fall' }) under a policy with an authentication strength. It applies to only guests who sign in with Microsoft Entra ID, not to those who use a one-time passcode, Google or another identity provider." }
        $guestText = if ($underStrength -gt 0) { "$($userCoverage.Uncovered.Count) of $(Format-CAInvCount $userCoverage.Total 'B2B collaboration guest') $(if ($userCoverage.Uncovered.Count -eq 1) { 'has' } else { 'have' }) no policy that asks every kind of guest for MFA." }
            elseif ($userCoverage.Verdict -eq 'Failed') { "$($userCoverage.Uncovered.Count) of $(Format-CAInvCount $userCoverage.Total 'B2B collaboration guest') can reach resources without MFA." }
            elseif ($userCoverage.Verdict -eq 'Skipped' -and $userCoverage.Total -gt 0) { 'Coverage of the B2B collaboration guests is not fully measured.' } else { '' }
        $typeText = if ($missing.Count -gt 0) { 'Other external users are not fully required to do MFA.' } else { '' }

        $link = [ordered]@{ 'Conditional Access for external users' = 'https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access' }
        $watch = @('Do not use an authentication strength: it does not reach guests who sign in with a one-time passcode, Google or a Microsoft account.') + @(Get-CAInvCoverageWatchOut -Coverage $userCoverage)
        # Guests are never added to a policy that blocks, also not to one that only needs to be switched on.
        $counted = @($qualifying) + @(if ($openClient.Count -eq 0) { $parts })
        $writable = @($counted | Where-Object { -not (Test-CAInvPolicyBlocks -Policy $_) })
        $blocking = @($view.Policies | Where-Object { Test-CAInvPolicyBlocks -Policy $_ } | ForEach-Object displayName)
        $ready = @($view.Ready | Where-Object { $_ -notin $blocking })
        # The client app text and step only when the halves themselves reach every user, and every open guest type apart from
        # the client app part. A half for employees, or one that reaches only some guests, is not described as covering guests (brief B1).
        $clientGap = 'only some client apps, such as legacy clients'
        $halfTypes = @($entries | Where-Object { $_.Policy -in $parts -and @($_.Gaps | Where-Object { $_ -ne $clientGap }).Count -eq 0 } | ForEach-Object Type)
        $halfCoverage = Get-CAInvUserCoverage -Policies @($qualifying + $parts) -Users $guests
        $halvesReach = ($halfCoverage.Verdict -eq 'Passed' -or $halfCoverage.Total -eq 0) -and @($missing | Where-Object { $_ -notin $halfTypes }).Count -eq 0
        $clientText = ''
        if ($openClient.Count -gt 0 -and $halvesReach) {
            $openApps = if ('apps' -in $openClient) { 'Mobile apps and desktop clients' } else { 'Browser' }
            $doneApps = if ('apps' -in $openClient) { 'browsers' } else { 'mobile apps and desktop clients' }
            $clientText = "Guests and other external users must do MFA only in $doneApps. "
            $clientSetting = "Client apps: $openApps"
        }
        if ($writable.Count -eq 0) {
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that requires MFA for guests and other external users.' -Narrowed $view.Narrowed -Ready $ready -WatchOut $watch -Link $link -Settings ([ordered]@{
                    'Users, include'   = 'Guest or external users: B2B collaboration guest users and Other external users, all external organizations'
                    'Target resources' = 'All resources, without exclusions'
                    'Conditions'       = $(if ($openClient.Count -gt 0 -and $halvesReach) { $clientSetting } else { 'None' })
                    'Grant'            = 'Require multifactor authentication'
                })
        }
        else {
            $steps = @(if ($userCoverage.Verdict -eq 'Failed') { Get-CAInvCoverageStep -Coverage $userCoverage -Policies $counted -Guest -Permission $permission -Ready $(if ($missing.Count -eq 0) { $ready }) })
            if ($missing.Count -gt 0) {
                # A narrowed policy stays as it is, and a policy that also holds employees is not changed for guests.
                # Only a complete policy is named for the other types; a half is not (brief B3).
                $forGuests = @($writable | Where-Object { $_ -in $qualifying -and (Test-CAInvPolicyOnlyGuests $_) })
                # A half whose only gap is its client app is not a place to add a type that it already has.
                $partial = @($entries | Where-Object { (Test-CAInvPolicyOnlyGuests $_.Policy) -and @($_.Gaps | Where-Object { $_ -ne $clientGap }).Count -gt 0 -and -not (Test-CAInvPolicyBlocks -Policy $_.Policy) -and @(Get-CAInvPolicyNarrowing -Policy $_.Policy).Count -eq 0 } | ForEach-Object { [string]$_.Policy.displayName })
                $typeStep = if ($partial.Count -gt 0) { "Fix what the row **Other external users** names for $(Format-CAInvFixName $partial): all resources, all external organizations, grant **Require multifactor authentication**." }
                elseif ($forGuests.Count -gt 0) { "Open $(Format-CAInvFixName @($forGuests | ForEach-Object displayName | Select-Object -First 1)), and under **Users** > **Include** > **Guest or external users** add **Other external users**, all organizations." }
                else { 'Create a separate policy for **Other external users**, all organizations: all resources, grant **Require multifactor authentication**. Start in **Report-only**, then set it to **On**.' }
                if ($ready.Count -gt 0) { $typeStep = "Does $(Format-CAInvFixName $ready) cover the open guests and **Other external users**? Check its impact in **Report-only** and set it to **On**. If not: $($typeStep.Substring(0, 1).ToLower())$($typeStep.Substring(1))" }
                $steps += $typeStep
            }
            if ($userCoverage.Verdict -ne 'Failed') { $steps += 'Check with **What If** for one guest that the policy applies.' }
            $fix = Format-CAInvFix -Goal 'bring the guests and external users in the table under a policy that requires MFA.' -Steps $steps -WatchOut @($watch | Where-Object { $userCoverage.Verdict -ne 'Failed' -or $_ -notlike '*may be*emergency account*' }) -Link $link
        }
        # Only a strength: every open guest and every missing type is asked for MFA only through an authentication strength, which
        # does not reach every kind of guest. Nobody is proven unprotected, so this is not Failed (decision 31 December 2026).
        $strengthGap = 'authentication strength does not count'
        $missingByStrength = @($missing | Where-Object { $type = $_; @($entries | Where-Object { $_.Type -eq $type -and @($_.Gaps).Count -eq 1 -and @($_.Gaps)[0] -eq $strengthGap }).Count -gt 0 })
        $strengthOnly = $missingByStrength.Count -eq $missing.Count -and ($userCoverage.Uncovered.Count -eq 0 -or $underStrength -eq $userCoverage.Uncovered.Count) -and ($underStrength -gt 0 -or $missing.Count -gt 0)
        if ($strengthOnly) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "$clientText$guestText $typeText$gone".Trim() -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        Complete-CAInvTest -Passed $false -Summary "$clientText$guestText $typeText$gone".Trim() -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest MFA coverage could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
