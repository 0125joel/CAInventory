function Test-MpCAInvIdentity04 {
    [MaesterTest(Id='MP.CA.Inv.Identity-04',Title='Possible service accounts in ''All users'' policies reviewed',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object {
            $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
        })
        if ($policies.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled all-users CA policies apply to this cross-check.' }
        # Learn: a policy for all users does not apply to the user account of an agent.
        $agentUsers = Get-CAInvAgentUserId
        $users = @(Read-CAInvIdentityUser | Where-Object {
            $_.userType -eq 'Member' -and $_.accountEnabled -and -not $agentUsers.Contains([string]$_.id) -and
            [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -ne '#microsoft.graph.agentUser' -and
            "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($role in $roles) {
            if ($role.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or $role.roleName -eq 'Directory Synchronization Accounts') {
                if (-not [string]::IsNullOrEmpty([string]$role.principalId)) { [void]$syncIds.Add([string]$role.principalId) }
            }
        }
        $policyScopes = @(foreach ($policy in $policies) {
            $excluded = Get-CAInvPolicyExcludedId -Policy $policy
            [pscustomobject]@{ ExcludedIds = $excluded.Ids; Excluded = $excluded }
        })
        $unread = [System.Collections.Generic.List[string]]::new()
        $candidates = @(foreach ($user in $users) {
            $userId = [string]$user.id
            if ($syncIds.Contains($userId)) { continue }
            $userUnread = ''
            $proven = $false
            foreach ($scope in $policyScopes) {
                if ($scope.ExcludedIds.Contains($userId)) { continue }
                $doubt = Get-CAInvExclusionDoubt -Excluded $scope.Excluded -UserId $userId
                if ($doubt) { if (-not $userUnread) { $userUnread = $doubt }; continue }
                $proven = $true
                break
            }
            if ($proven) { $user } elseif ($userUnread) { $unread.Add($userUnread) }
        })
        # Package 5 (decision 2026-12-19): a name pattern never proves that no such account is in scope; a person must confirm it.
        if ($candidates.Count -eq 0) {
            if ($unread.Count -gt 0) { throw $unread[0] }
            $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Identity-04'
            if ($confirmation.Valid) { return Complete-CAInvTest -Passed $true -Summary "No account whose name looks like a service or shared account falls in scope of an all-users policy, and a person confirmed on $($confirmation.Date) that no such account is in scope. The confirmation is valid until $($confirmation.Expires)." }
            return Complete-CAInvTest -Investigate -Summary "No account whose name looks like a service or shared account falls in scope of an all-users policy. A name does not prove that no such account is in scope. Confirm it.$($confirmation.Note)" -Expected 'A person confirmed that no service or shared account is in scope of an all-users policy, recorded in CAInventory.ManualConfirmations.'
        }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-04'
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $isAccepted = @{}
        foreach ($candidate in $candidates) { $isAccepted[[string]$candidate.id] = $accepted.Names.Contains([string]$candidate.id) -or $accepted.Names.Contains([string]$candidate.userPrincipalName) }
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                Id=$row.User.id; User=$row.User.userPrincipalName; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
                Accepted=$isAccepted[[string]$row.User.id]
            }
        })
        $anyAccepted = @($evidence | Where-Object Accepted).Count -gt 0
        $rows = @(foreach ($row in $activity.Rows) {
            $bucket = Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn
            $line = [ordered]@{
                Account = $row.User.userPrincipalName
                'Last sign-in' = $(if ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } })
            }
            if ($anyAccepted) { $line['Accepted'] = if ($isAccepted[[string]$row.User.id]) { 'Yes' } else { 'No' } }
            [pscustomobject]$line
        })
        $open = @($candidates | Where-Object { -not $isAccepted[[string]$_.id] })
        $acceptedCount = $candidates.Count - $open.Count
        if ($open.Count -gt 0) {
            $summary = "$(Format-CAInvCount $open.Count 'account') whose name looks like a service or shared account $(if ($open.Count -eq 1) { 'falls' } else { 'fall' }) in scope of an all-users policy, so $(if ($open.Count -eq 1) { 'it gets' } else { 'they get' }) the same requirements as people."
            if ($acceptedCount -gt 0) { $summary += " $(Format-CAInvCount $acceptedCount 'other account' 'other accounts') you accepted." }
            return Complete-CAInvTest -Investigate -Summary "$summary$($accepted.Note)" -Table $rows -Expected 'Each of these accounts is either confirmed as a regular user, or is excluded from the all-users policies and covered by a policy built for service or shared accounts.' -AffectedObjects $open -AffectedObjectType Users -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $candidates.Count 'account') whose name looks like a service or shared account $(if ($candidates.Count -eq 1) { 'is' } else { 'are' }) in scope of an all-users policy, and you accepted each of them in CAInventory.AcceptedFindings.$($accepted.Note)" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account scope review incomplete: $($_.Exception.Message)" }
}
