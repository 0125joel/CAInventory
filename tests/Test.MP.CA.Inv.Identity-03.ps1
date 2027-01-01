function Test-MpCAInvIdentity03 {
    [MaesterTest(Id='MP.CA.Inv.Identity-03',Title='Every member in an ''All users'' policy can do MFA',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Control='cis-m365:5.2.3.4',Service='Graph',Tag='Identity',Author='0125joel')]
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
        if ($policies.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No policy that is on targets all users at sign-in, so there is nothing to cross-check.' -Evidence @(Get-CAInvPolicyEvidence $allPolicies) -Fix 'Nothing to fix: no policy that is on targets all users.' }
        # Learn: a policy for all users does not apply to the user account of an agent.
        $agentUsers = Get-CAInvAgentUserId
        # E28: signInActivity needs Microsoft Entra ID P1 and AuditLog.Read.All. Refused, the list is read without it; the MFA verdict does not use it.
        $signInRead = $true
        try { $allUsers = @(Read-CAInvIdentityUser) }
        catch { if (-not (Test-CAInvReadError $_)) { throw }; $signInRead = $false; $allUsers = @(Read-CAInvDirectoryUser) }
        $members = @($allUsers | Where-Object { $_.userType -eq 'Member' -and $_.accountEnabled -and -not $agentUsers.Contains([string]$_.id) -and
            [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -ne '#microsoft.graph.agentUser' })
        # Learn: an external member can do MFA in the home tenant, when you trust that, so its registration here proves nothing.
        $external = @($members | Where-Object { (Get-CAInvUserGuestType -User $_) -eq 'b2bCollaborationMember' })
        $users = @($members | Where-Object { (Get-CAInvUserGuestType -User $_) -ne 'b2bCollaborationMember' })
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($role in $roles) {
            if ($role.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or $role.roleName -eq 'Directory Synchronization Accounts') {
                if (-not [string]::IsNullOrEmpty([string]$role.principalId)) { [void]$syncIds.Add([string]$role.principalId) }
            }
        }
        $registration = @(Read-CAInvGraph -Uri 'reports/authenticationMethods/userRegistrationDetails' -ApiVersion v1.0)
        $regById = @{}
        foreach ($row in $registration) { $regById[[string]$row.id] = $row }
        $policyScopes = @(foreach ($policy in $policies) {
            $excluded = Get-CAInvPolicyExcludedId -Policy $policy
            [pscustomobject]@{
                Id = $policy.id
                ExcludedIds = $excluded.Ids
                Excluded = $excluded
            }
        })
        $missingRegistration = [System.Collections.Generic.HashSet[string]]::new()
        $unread = [System.Collections.Generic.List[string]]::new()
        $judged = 0
        $candidates = @(foreach ($user in $users) {
            $userId = [string]$user.id
            if ($syncIds.Contains($userId)) { continue }
            $detail = $regById[$userId]
            $userUnread = ''
            $proven = $false
            $inScope = $false
            foreach ($scope in $policyScopes) {
                if ($scope.ExcludedIds.Contains($userId)) { continue }
                $doubt = Get-CAInvExclusionDoubt -Excluded $scope.Excluded -UserId $userId
                if ($doubt) { if (-not $userUnread) { $userUnread = $doubt }; continue }
                $inScope = $true
                if (-not $detail -or $null -eq $detail.isMfaCapable) { [void]$missingRegistration.Add($userId); continue }
                if (-not $detail.isMfaCapable) { $proven = $true; break }
            }
            # An exclusion that could not be read changes nothing for someone who can do MFA.
            if ($inScope -or ($userUnread -and $detail -and $detail.isMfaCapable)) { $judged++ }
            if ($proven) { $user }
            elseif ($userUnread -and -not $missingRegistration.Contains($userId) -and -not ($detail -and $detail.isMfaCapable)) { $unread.Add($userUnread) }
        })
        # V10 (Learn): a registered external MFA method counts as MFA, when its configuration is on and targets the member (helper).
        # Read only for the members that would be proven unable to do MFA. E04: a member whose external methods cannot be read is unknown.
        $externalUnread = @{}
        $externalGone = @()
        $externalMfa = Get-CAInvExternalMfaUser -UserId @($candidates | ForEach-Object { [string]$_.id }) -Unread ([ref]$externalUnread) -Gone ([ref]$externalGone)
        $candidates = @($candidates | Where-Object { $memberId = [string]$_.id; -not $externalMfa[$memberId] -and $memberId -notin $externalGone -and -not $externalUnread.ContainsKey($memberId) })
        foreach ($reason in $externalUnread.Values) { $unread.Add([string]$reason) }
        # E03: an unread exclusion decides only after the external MFA filter, so a member with external MFA does not hide it.
        if ($candidates.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                Id=$row.User.id; User=$row.User.userPrincipalName; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        $policyRows = @($policies | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        $facts = [ordered]@{}
        if (-not $signInRead) { $facts['Sign-in activity'] = 'Not read. `signInActivity` needs Microsoft Entra ID P1 or P2 and the permission AuditLog.Read.All. The result does not depend on it.' }
        if ($external.Count -gt 0) { $facts['Not judged'] = "$(Format-CAInvCount $external.Count 'external member'). They can do MFA in their own organization, when you trust that. ``MP.CA.Inv.Identity-23`` judges the policies for them." }
        if ($judged -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No enabled member of your own organization falls in scope of a policy for all users, so there is nobody to judge.' -PolicyTable $policyRows -Fact $facts -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix: there is no member to judge.' }
        if ($evidence.Count -gt 0 -or $missingRegistration.Count -gt 0) {
            $missingUsers = @($users | Where-Object { $missingRegistration.Contains([string]$_.id) })
            if ($missingRegistration.Count -gt 0) { $facts['No registration data'] = "$(Format-CAInvCount $missingRegistration.Count 'member') $(if ($missingRegistration.Count -eq 1) { 'has' } else { 'have' }) no registration data, so MFA readiness is unknown." }
            $unreadNote = Format-CAInvUnreadNote -Reasons $unread -Singular 'member'
            if ($unreadNote) { $facts['Not checked'] = $unreadNote.Trim() }
            # Measured: the report calls someone with only Windows Hello for Business not capable, and CIS 5.2.3.4 follows the report.
            $helloOnly = @($candidates | Where-Object { @(Get-CAInvProperty $regById[[string]$_.id] 'methodsRegistered' @()) -contains 'windowsHelloForBusiness' }).Count
            if ($helloOnly -gt 0) { $facts['Windows Hello for Business'] = "$(Format-CAInvCount $helloOnly 'member') in the table $(if ($helloOnly -eq 1) { 'has' } else { 'have' }) it. It counts as MFA on the device itself, but not on another device, so Microsoft's report does not call them MFA capable." }
            $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies); cannotDoMfa = $evidence; noRegistrationData = @($missingRegistration) })
            # Every member counts (CIS 5.2.3.4); the ones in use come first, because they get stuck first.
            $rows = @(foreach ($row in @($activity.Rows | Sort-Object @{ Expression = { if ($_.LastSignIn) { $_.LastSignIn } else { [datetimeoffset]::MinValue } }; Descending = $true }, @{ Expression = { $_.User.userPrincipalName } })) {
                $bucket = Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn
                [pscustomobject]@{
                    Member = $row.User.userPrincipalName
                    'Last sign-in' = $(if (-not $signInRead) { 'Not read' } elseif ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                    Activity = $(if (-not $signInRead) { 'Not read' } else { switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } } })
                }
            })
            if ($evidence.Count -eq 0) {
                $missingRows = @($missingUsers | Sort-Object userPrincipalName | ForEach-Object { [pscustomobject]@{ Member = $_.userPrincipalName; 'MFA registration' = 'No data' } })
                $fix = Format-CAInvFix -Goal 'get registration data for the members in the table.' -Steps @(
                    'Give the account or app that runs Maester the Microsoft Graph permission `AuditLog.Read.All`.'
                    'The registration report runs behind: for new accounts, wait and run the test again.'
                )
                return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: $(Format-CAInvCount $missingRegistration.Count 'member') $(if ($missingRegistration.Count -eq 1) { 'has' } else { 'have' }) no registration data, and nobody is proven unable to do MFA." -PolicyTable $policyRows -Table $missingRows -Fact $facts -Evidence $raw -Fix $fix
            }
            $active = @($evidence | Where-Object ActivityClassification -eq 'active')
            $activeText = if (-not $activity.HasActivityData) { '' }
                elseif ($evidence.Count -eq 1) { " That member $(if ($active.Count) { 'signed in' } else { 'did not sign in' }) during the last 90 days." }
                else { " $($active.Count) of them signed in during the last 90 days." }
            $inUse = @($evidence | Where-Object ActivityClassification -ne 'dormant/cleanup')
            $dormant = @($evidence | Where-Object ActivityClassification -eq 'dormant/cleanup')
            $steps = @(
                if ($inUse.Count -gt 0) {
                    "Ask $(Format-CAInvFixName @($inUse | ForEach-Object User)) to register a method at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo)."
                    'Give a member without any method a Temporary Access Pass to start with (`MP.CA.Inv.Auth-03`).'
                }
                if ($dormant.Count -gt 0) { 'Disable accounts that are no longer used; the table shows the last sign-in. Never disable an emergency account: it rarely signs in. Give it a method instead.' }
                'For a service account, see `MP.CA.Inv.Identity-04`.'
                'Run the test again. The registration report runs behind, so a new registration can take a while to show.'
            )
            $fix = Format-CAInvFix -Goal 'every member in scope of the policies for all users can do MFA.' -Steps $steps -WatchOut 'A member who cannot do MFA is locked out as soon as a policy requires it.' -Link ([ordered]@{ 'Combined security information registration' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-registration-mfa-sspr-combined' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $evidence.Count 'member') $(if ($evidence.Count -eq 1) { 'is' } else { 'are' }) not MFA capable yet.$activeText" -PolicyTable $policyRows -Table $rows -Fact $facts -Expected 'Every enabled member in scope of an all-users policy can do MFA.' -AffectedObjects $candidates -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "Every enabled member$(if ($external.Count -gt 0) { ' of your own organization' }) who falls in scope of an all-users policy can do MFA." -PolicyTable $policyRows -Fact $facts -Evidence ([pscustomobject]@{ Members=$users.Count; PolicyCount=$policies.Count; policies=@(Get-CAInvPolicyEvidence $policies); first500Members=@($users | Select-Object -First 500) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "MFA capability cross-check incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'UserAuthenticationMethod.Read.All') }
}
