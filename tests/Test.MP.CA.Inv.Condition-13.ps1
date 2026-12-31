function Test-MpCAInvCondition13 {
    [MaesterTest(Id='MP.CA.Inv.Condition-13',Title='Authentication transfer blocked',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1550.001',Control='cis-m365:5.2.2.17',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-transfer',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # transferMethods is a flags enum: Graph returns one string such as 'deviceCodeFlow,authenticationTransfer'.
        function Get-TransferMethod($Policy) {
            @(@(Get-CAInvProperty $Policy 'conditions.authenticationFlows.transferMethods' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
        }
        function Get-FlowRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            [pscustomobject]@{
                Policy    = $row.Policy
                State     = $row.State
                Users     = if (@(Get-CAInvProperty $Policy 'conditions.users.includeUsers' @()) -contains 'All') { 'All users' } else { 'Selected users' }
                Resources = if (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application 'All') { 'All resources' } else { 'Selected resources' }
                Action    = if (Test-CAInvPolicyBlocks $Policy) { 'Blocks' } else { 'Does not block' }
            }
        }
        # An extra fact next to the verdict; nothing is added when the sign-in logs cannot be read.
        function Get-TransferFact {
            $fact = Get-CAInvSignInFact -Query 'SigninLogs | where TimeGenerated > ago({days}d) | extend Transfer = OriginalTransferMethod == "authenticationTransfer" and ResultType == "0" | summarize Total = count(), SignIns = countif(Transfer), Users = dcountif(UserId, Transfer)'
            # Without any sign-in the log says nothing about use. A later sign-in in the same session keeps the mark (Learn, protocol tracking).
            if (-not $fact.Read -or $fact.Rows.Count -eq 0 -or [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -eq 0) { return '' }
            $signIns = [int]$fact.Rows[0].SignIns
            if ($signIns -eq 0) { return "No successful sign-in of the last $($fact.Days) days belongs to a session that started with authentication transfer." }
            "$(Format-CAInvCount $signIns 'successful sign-in') by $(Format-CAInvCount ([int]$fact.Rows[0].Users) 'user') in the last $($fact.Days) days $(if ($signIns -eq 1) { 'belongs' } else { 'belong' }) to a session that started with authentication transfer."
        }
        $transfer = @($policies | Where-Object { (Get-TransferMethod $_) -contains 'authenticationTransfer' })
        # Which users a policy targets does not matter: every enabled user must end up blocked.
        # A browser policy and an apps policy together cover every modern client (E09). Each one is a part; the slices decide
        # whether the parts together cover every client. A policy for legacy clients only does not count.
        function Test-OnePart($Policy) {
            $types = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
            'all' -notin $types -and ('browser' -in $types) -ne ('mobileAppsAndDesktopClients' -in $types)
        }
        $blockingAny = @($transfer | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and ((Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -or (Test-OnePart $_)) -and (Test-CAInvPolicyBlocks $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        # Authentication flows are the point of this check; any other condition limits the policy to part of the
        # sign-ins, so such a policy does not count.
        $qualifying = @($blockingAny | Where-Object { (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0 })
        $parts = @($blockingAny | Where-Object { $_ -notin $qualifying -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows, ClientApps).Count -eq 0 })
        $narrowed = @($blockingAny | Where-Object { $_ -notin $qualifying -and $_ -notin $parts })
        # Microsoft Learn: block it "unless you have a documented business need". That need is a decision of the organization.
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Condition-13'
        $acceptedAll = $accepted.Names.Contains('All users')
        $expected = 'Every enabled user is included, and not excluded, by a policy that is on and blocks authentication transfer on all resources. A documented business need can be accepted: add ''MP.CA.Inv.Condition-13|All users=yyyy-MM-dd'' to CAInventory.AcceptedFindings, or name a user or excluded group.'
        $link = [ordered]@{ 'Block authentication flows' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows#authentication-transfer-policies' }
        $transferRows = @($transfer | Sort-Object displayName | ForEach-Object {
            $row = Get-FlowRow $_
            $labels = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow @('AuthenticationFlows'; if (Test-OnePart $_) { 'ClientApps' }) | ForEach-Object Label)
            $reasons = @(
                if (-not (Test-CAInvPolicyEnabled $_)) { $row.State.ToLowerInvariant() }
                if (-not (Test-CAInvPolicyBlocks $_)) { 'does not block' }
                if (-not (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')) { 'not all resources' }
                if ($labels.Count -gt 0) { "narrowed by $($labels -join ', ')" }
                elseif (-not (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and -not (Test-OnePart $_)) { 'not for modern clients' }
            )
            $counted = if ($reasons.Count -gt 0) { "No, $($reasons -join '; ')" } elseif (Test-OnePart $_) { "Yes, for $(if ('browser' -in @(Get-CAInvProperty $_ 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" } else { 'Yes' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Users = $row.Users; Counted = $counted }
        })
        $use = Get-TransferFact
        $facts = [ordered]@{}
        if ($use) { $facts['Use'] = $use }
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $transfer) })
        if ($qualifying.Count + $parts.Count -eq 0 -and $acceptedAll) {
            return Complete-CAInvTest -Passed $true -Summary 'Authentication transfer is not blocked for all users, and you accepted that for all users as a documented business need.' -Table $transferRows -Fact $facts -AffectedObjects $transfer -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
        }
        if ($qualifying.Count + $parts.Count -eq 0) {
            if ($transfer.Count -eq 0) { $facts['Policies'] = 'None has authentication transfer in its authentication flows condition.' }
            $enabled = @($transfer | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($transfer | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $status = if ($narrowed.Count -gt 0) { "$(Format-CAInvCount $narrowed.Count 'policy blocks' 'policies block') it on all resources, but only for part of the sign-ins." }
            elseif ($transfer.Count -eq 0) { 'No policy targets it.' }
            elseif ($enabled.Count -eq 0) { "$(Format-CAInvCount $transfer.Count 'policy targets' 'policies target') it, but none is on ($($reportOnly.Count) in report-only, the rest off)." }
            else { "$(Format-CAInvCount $enabled.Count 'policy that is on targets' 'policies that are on target') it, but none blocks it on all resources." }
            # Policies that would count once they are on.
            $ready = @($transfer | Where-Object {
                -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyBlocks $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and
                (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All') -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0
            })
            # Always a new policy, also next to one that blocks device code flow: a policy that is on is not widened.
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that blocks authentication transfer for all users.' -Settings ([ordered]@{
                'Users, include'                    = 'All users'
                'Users, exclude'                    = 'Emergency accounts'
                'Target resources'                  = 'All resources'
                'Conditions > Authentication flows' = 'Authentication transfer'
                'Grant'                             = 'Block access'
            }) -Narrowed @($narrowed | ForEach-Object displayName) -Ready @($ready | ForEach-Object displayName) -Link $link
            $affected = if ($narrowed.Count -gt 0) { $narrowed } else { $transfer }
            return Complete-CAInvTest -Passed $false -Summary "Authentication transfer is not blocked for all users on all resources. $status" -Table $transferRows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        $users = @(Get-CAInvCoverageUser)
        # Without a policy for the other client apps there are no slices, so a part covers nobody.
        $pool = @($qualifying) + @($parts)
        $missing = @()
        $slices = @(if ($parts.Count -gt 0) { Get-CAInvPolicySlice -Policies $pool -ClientApp -Missing ([ref]$missing) })
        # Whoever a policy blocks at every sign-in is covered too. Such a policy is never one to add users to.
        $full = @(Get-CAInvFullBlockPolicy -Policies $policies)
        $transferRows += @($full | ForEach-Object { $row = Get-FlowRow $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Users = $row.Users; Counted = 'Yes, blocks every sign-in' } })
        $transfer = @($transfer + $full)
        $coverage = Get-CAInvUserCoverage -Policies @($qualifying + $full) -Slices $slices -Users $users -Narrowed $narrowed -Allow AuthenticationFlows
        # The users that this check judges: all of them, less the accepted ones.
        $judged = $users
        $acceptedNote = ''
        $acceptedRows = @()
        if ($coverage.Verdict -ne 'Passed' -and $coverage.Total -gt 0 -and $accepted.Names.Count -gt 0) {
            if ($acceptedAll) {
                $facts['Coverage'] = $coverage.Count
                return Complete-CAInvTest -Passed $true -Summary 'Authentication transfer is not proven to be blocked for every user, and you accepted that for all users as a documented business need.' -PolicyTable $transferRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $transfer); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
            }
            # A group counts only when a counted policy excludes it: then its members are the accepted exception.
            $groupIds = @($pool | ForEach-Object { Get-CAInvProperty $_ 'conditions.users.excludeGroups' @() } | Where-Object { $_ } | Select-Object -Unique)
            $groupNames = if ($groupIds.Count -gt 0) { Resolve-CAInvName -Id $groupIds } else { @{} }
            $groups = @($groupIds | Where-Object { $accepted.Names.Contains([string]$_) -or ($groupNames[$_] -and $accepted.Names.Contains([string]$groupNames[$_])) })
            $why = @{}
            foreach ($item in $coverage.Uncovered) {
                $name = @($item.Id, [string]$item.User.userPrincipalName | Where-Object { $_ -and $accepted.Names.Contains($_) })
                $group = @($item.Exclusions | Where-Object { $_.Via -eq 'group' -and $_.Id -in $groups })
                if ($name.Count -gt 0) { $why[$item.Id] = 'The user is accepted in CAInventory.AcceptedFindings' }
                elseif ($group.Count -gt 0) { $why[$item.Id] = "Group $(if ($groupNames[$group[0].Id]) { $groupNames[$group[0].Id] } else { $group[0].Id }) is accepted in CAInventory.AcceptedFindings" }
            }
            if ($why.Count -gt 0) {
                $acceptedRows = @($coverage.Uncovered | Where-Object { $why.ContainsKey($_.Id) } | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ User = Format-CAInvUserName $_.User; Result = 'Accepted'; Why = $why[$_.Id] } })
                $acceptedNote = "$(Format-CAInvCount $why.Count 'user') without the block $(if ($why.Count -eq 1) { 'is' } else { 'are' }) accepted in CAInventory.AcceptedFindings."
                $facts['Accepted'] = $acceptedNote
                $rest = @($users | Where-Object { -not $why.ContainsKey([string]$_.id) })
                if ($rest.Count -eq 0) {
                    return Complete-CAInvTest -Passed $true -Summary 'Authentication transfer is not blocked for any user, and you accepted each of them in CAInventory.AcceptedFindings.' -PolicyTable $transferRows -Table $acceptedRows -MaxRows 60 -Fact $facts -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $transfer); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
                }
                $judged = $rest
                $coverage = Get-CAInvUserCoverage -Policies @($qualifying + $full) -Slices $slices -Users $rest -Narrowed $narrowed -Allow AuthenticationFlows
                $coverage.ShortRows = @($coverage.ShortRows) + $acceptedRows
            }
        }
        if ($coverage.Verdict -ne 'Passed') {
            $lead = 'Authentication transfer is not blocked for every user.'
            $more = @{}
            if ($missing.Count -gt 0) {
                $leaveOut = "Emergency accounts$(if ($acceptedNote) { ', and the users that you accepted' })"
                $openApps = if ('apps' -in $missing) { 'Mobile apps and desktop clients' } else { 'Browser' }
                $doneApps = if ('apps' -in $missing) { 'browsers' } else { 'mobile apps and desktop clients' }
                # The policies that are there must block authentication transfer for every user alone (A1). Otherwise the normal conclusion and a new policy.
                $half = Get-CAInvUserCoverage -Policies @($pool + $full) -Users $judged -Narrowed $narrowed -Allow AuthenticationFlows
                if ($half.Verdict -eq 'Passed') {
                    $lead = "Authentication transfer is blocked only for $doneApps."
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'also block authentication transfer for the other client apps.' -Settings ([ordered]@{
                                    'Users, include'                    = 'All users'
                                    'Users, exclude'                    = $leaveOut
                                    'Target resources'                  = 'All resources'
                                    'Conditions > Client apps'          = $openApps
                                    'Conditions > Authentication flows' = 'Authentication transfer'
                                    'Grant'                             = 'Block access'
                                }) -Link $link) }
                }
                else {
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'create a policy that blocks authentication transfer for all users.' -Settings ([ordered]@{
                                    'Users, include'                    = 'All users'
                                    'Users, exclude'                    = $leaveOut
                                    'Target resources'                  = 'All resources'
                                    'Conditions > Authentication flows' = 'Authentication transfer'
                                    'Grant'                             = 'Block access'
                                }) -Narrowed @($narrowed | ForEach-Object displayName) -Link $link) }
                }
            }
            return Complete-CAInvUserCoverage -Block -Coverage $coverage -Lead $lead -Expected $expected -AffectedObjects $pool -PolicyTable $transferRows -EvidencePolicy $transfer -Fact $facts -Goal 'bring the users in the table under a policy that already blocks authentication transfer.' -Link $link @more
        }
        # A policy that excludes apps is not 'all resources'. When the policies without such an exclusion already cover every user, the
        # conclusion stays 'all resources' (A4).
        $plainQualifying = @($qualifying | Where-Object { -not (Get-CAInvPolicyTarget -Policy $_).LeavesOut })
        $plainPool = @($plainQualifying) + @($parts | Where-Object { -not (Get-CAInvPolicyTarget -Policy $_).LeavesOut })
        $plainMissing = @()
        $plainSlices = @(if ($plainPool.Count -gt 0 -and $parts.Count -gt 0) { Get-CAInvPolicySlice -Policies $plainPool -ClientApp -Missing ([ref]$plainMissing) })
        $plainCoverage = Get-CAInvUserCoverage -Policies @($plainQualifying + $full) -Slices $(if ($plainMissing.Count -eq 0) { $plainSlices } else { @() }) -Users $judged -Narrowed $narrowed -Allow AuthenticationFlows
        $excluded = if ($plainCoverage.Verdict -eq 'Passed') { '' } else { Get-CAInvExcludedApplicationNote -Policies $pool }
        if ($excluded) { $facts['Excluded applications'] = $excluded.Trim() }
        Complete-CAInvTest -Passed $true -Summary "Authentication transfer is blocked for every $(if ($acceptedNote) { 'other ' })user on all resources$(if ($excluded) { ' except the excluded applications' }). $($coverage.Count)" -PolicyTable $transferRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $transfer); users = @($coverage.Evidence); accepted = $acceptedRows }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether authentication transfer is blocked could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
