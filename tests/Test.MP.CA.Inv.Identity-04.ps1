function Test-MpCAInvIdentity04 {
    [MaesterTest(Id='MP.CA.Inv.Identity-04',Title='Possible service accounts in ''All users'' policies reviewed',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $allPolicies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $policies = @($allPolicies | Where-Object {
            $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' -and
                # First where the policy applies: one for only an authentication context, or with target None, never meets a normal sign-in.
                -not (Test-CAInvPolicyOnlyStepUp $_) -and -not (Test-CAInvPolicyNoTarget $_)
        })
        if ($policies.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No policy that is on targets all users at sign-in, so there is nothing to cross-check.' -Evidence @(Get-CAInvPolicyEvidence $allPolicies) -Fix 'Nothing to fix: no policy that is on targets all users.' }
        # Learn: a policy for all users does not apply to the user account of an agent.
        $agentUsers = Get-CAInvAgentUserId
        # E28: signInActivity needs Microsoft Entra ID P1 and AuditLog.Read.All. Refused, the list is read without it; the scope verdict does not use it.
        $signInRead = $true
        try { $allUsers = @(Read-CAInvIdentityUser) }
        catch { if (-not (Test-CAInvReadError $_)) { throw }; $signInRead = $false; $allUsers = @(Read-CAInvDirectoryUser) }
        $users = @($allUsers | Where-Object {
            $_.userType -eq 'Member' -and $_.accountEnabled -and -not $agentUsers.Contains([string]$_.id) -and
            [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -ne '#microsoft.graph.agentUser' -and
            ("$($_.userPrincipalName) $($_.displayName)" -replace '(_[^_\s]*#EXT#)?@\S*') -match '(?i)(?<!\p{L})(svc|sa-|(equip|equipment|service|shared|room|test|automation|noreply|no-reply)(?!\p{L}))'
        })
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($role in $roles) {
            if ($role.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or $role.roleName -eq 'Directory Synchronization Accounts') {
                if (-not [string]::IsNullOrEmpty([string]$role.principalId)) { [void]$syncIds.Add([string]$role.principalId) }
            }
        }
        # Learn: an external member is excluded by its guest type too. Its home tenant is not on the user object.
        $external = [pscustomobject]@{ Type = 'b2bCollaborationMember'; Tenants = @() }
        $policyScopes = @(foreach ($policy in $policies) {
            $guests = @((Get-CAInvPolicyIdentity -Policy $policy).Exclude.Guests)
            $excluded = Get-CAInvPolicyExcludedId -Policy $policy
            [pscustomobject]@{ ExcludedIds = $excluded.Ids; Excluded = $excluded; NoExternal = Test-CAInvGuestIncluded -Guest $external -In $guests; SomeExternal = $external.Type -in $guests.Type }
        })
        $unread = [System.Collections.Generic.List[string]]::new()
        $maybe = [System.Collections.Generic.HashSet[string]]::new()
        $candidates = @(foreach ($user in $users) {
            $userId = [string]$user.id
            if ($syncIds.Contains($userId)) { continue }
            $isExternal = (Get-CAInvUserGuestType -User $user) -eq $external.Type
            $userUnread = ''
            $proven = $false
            foreach ($scope in $policyScopes) {
                if ($scope.ExcludedIds.Contains($userId) -or ($isExternal -and $scope.NoExternal)) { continue }
                # Everything is read, but only a person can tell which organization an external member comes from.
                if ($isExternal -and $scope.SomeExternal) { [void]$maybe.Add($userId); continue }
                $doubt = Get-CAInvExclusionDoubt -Excluded $scope.Excluded -UserId $userId
                if ($doubt) { if (-not $userUnread) { $userUnread = $doubt }; continue }
                $proven = $true
                break
            }
            if ($proven) { [void]$maybe.Remove($userId) }
            if ($proven -or $maybe.Contains($userId)) { $user } elseif ($userUnread) { $unread.Add($userUnread) }
        })
        # Package 5 (decision 2026-12-19): a name pattern never proves that no such account is in scope; a person must confirm it.
        $policyRows = @($policies | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        if ($candidates.Count -eq 0) {
            if ($unread.Count -gt 0) { throw $unread[0] }
            $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Identity-04'
            $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies); namedAccounts = $users })
            $facts = [ordered]@{ 'Accounts' = 'No account with such a name is in scope.' }
            if ($confirmation.Valid) {
                $facts['Confirmation'] = "A person confirmed on $($confirmation.Date) that none is in scope. Valid until $($confirmation.Expires)."
                return Complete-CAInvTest -Passed $true -Summary "No account that looks like a service or shared account is in scope, and a person confirmed on $($confirmation.Date) that none is." -PolicyTable $policyRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
            }
            if ($confirmation.Note) { $facts['Confirmation'] = $confirmation.Note.Trim() }
            $fix = Format-CAInvFix -Goal 'confirm that no service or shared account is in scope of a policy for all users.' -Steps @(
                'Ask which accounts scripts, applications or several people use. A name check misses accounts with a normal name.'
                'Found one that the policy does not fit? Exclude it from the policy and give it its own policy.'
                'None? Add `MP.CA.Inv.Identity-04=yyyy-MM-dd` (today) to `CAInventory.ManualConfirmations`. It is valid for 365 days.'
            )
            return Complete-CAInvTest -Investigate -Summary 'No account that looks like a service or shared account is in scope. A name does not prove that no such account is in scope. Confirm it.' -PolicyTable $policyRows -Fact $facts -Expected 'A person confirmed that no service or shared account is in scope of an all-users policy, recorded in CAInventory.ManualConfirmations.' -Evidence $raw -Fix $fix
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
                'Last sign-in' = $(if (-not $signInRead) { 'Not read' } elseif ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(if (-not $signInRead) { 'Not read' } else { switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } } })
            }
            if ($anyAccepted) { $line['Accepted'] = if ($isAccepted[[string]$row.User.id]) { 'Yes' } else { 'No' } }
            [pscustomobject]$line
        })
        $open = @($candidates | Where-Object { -not $isAccepted[[string]$_.id] })
        $acceptedCount = $candidates.Count - $open.Count
        $facts = [ordered]@{}
        if (-not $signInRead) { $facts['Sign-in activity'] = 'Not read. `signInActivity` needs Microsoft Entra ID P1 or P2 and the permission AuditLog.Read.All. The result does not depend on it.' }
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        if ($maybe.Count -gt 0) { $facts['Maybe not in scope'] = "$(Format-CAInvFixName @($candidates | Where-Object { $maybe.Contains([string]$_.id) } | ForEach-Object userPrincipalName)): the policy excludes external users of specific organizations. If it excludes this one, accept the account." }
        if ($open.Count -eq 0) { $facts['Accepted'] = 'You accepted each of them in CAInventory.AcceptedFindings.' }
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies); accounts = $evidence })
        if ($open.Count -gt 0) {
            if ($acceptedCount -gt 0) { $facts['Not counted'] = "$(Format-CAInvCount $acceptedCount 'other account' 'other accounts') you accepted." }
            $names = Format-CAInvFixName @($open | ForEach-Object userPrincipalName)
            # A block needs nothing from the account and stays; only a grant it cannot meet, such as MFA, needs the exclusion.
            $unmet = @($policies | Where-Object {
                    -not (Test-CAInvPolicyBlocks $_) -and @(Get-CAInvPolicyControl -Policy $_).Count -gt 0
                } | ForEach-Object displayName)
            $until = if ($unmet.Count -gt 0) { "Until then, exclude it under **Users** > **Exclude** only from $(Format-CAInvFixName $unmet), which it cannot meet, and give it its own policy, for example one that blocks it outside a trusted location. Keep it in the policies that block, and accept it." }
                else { 'Keep it in the policies that block, which need no exclusion, and accept it.' }
            $fix = Format-CAInvFix -Goal "decide whether the policy for all users fits $names." -Steps @(
                'A person signs in with it: keep it in the policy, make sure it can do MFA, and accept it.'
                "A script or application uses it: replace it with a managed identity or service principal. $until"
                'Nobody uses it: disable it.'
                'To accept one, add `MP.CA.Inv.Identity-04|<user principal name>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`. It is valid for 365 days.'
            ) -WatchOut $(if ($unmet.Count -gt 0) { 'Make the account''s own policy before you exclude it, or it is left without protection.' })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $open.Count 'account') that $(if ($open.Count -eq 1) { 'looks' } else { 'look' }) like a service or shared account $(if ($open.Count -eq 1) { 'falls' } else { 'fall' })$(if (@($open | Where-Object { $maybe.Contains([string]$_.id) }).Count -gt 0) { ', or may fall,' }) in scope of an all-users policy." -PolicyTable $policyRows -Table $rows -Fact $facts -Expected 'Each of these accounts is outside the all-users policies, or accepted after a person looked at it: a regular user, or an account with its own policy.' -AffectedObjects $open -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $candidates.Count 'account') that $(if ($candidates.Count -eq 1) { 'looks' } else { 'look' }) like a service or shared account $(if ($candidates.Count -eq 1) { 'is' } else { 'are' }) in scope, and you accepted each of them." -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account scope review incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
