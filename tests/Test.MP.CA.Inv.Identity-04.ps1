function Test-MpCAInvIdentity04 {
    [MaesterTest(Id='MP.CA.Inv.Identity-04',Title="Service account (heuristic) within 'All users' scope",Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object {
            $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
        })
        if ($policies.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled all-users CA policies apply to this cross-check.' }
        $users = @(Read-CAInvIdentityUser | Where-Object {
            $_.userType -eq 'Member' -and $_.accountEnabled -and
            "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($role in $roles) {
            if ($role.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or $role.roleName -eq 'Directory Synchronization Accounts') {
                if (-not [string]::IsNullOrEmpty([string]$role.principalId)) { [void]$syncIds.Add([string]$role.principalId) }
            }
        }
        $groupIds = @(foreach ($policy in $policies) { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() })
        $members = Read-CAInvIdentityMembership -GroupIds $groupIds
        $policyScopes = @(foreach ($policy in $policies) {
            $excludedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($uid in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())) {
                if (-not [string]::IsNullOrEmpty([string]$uid)) { [void]$excludedIds.Add([string]$uid) }
            }
            foreach ($gid in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @())) {
                if ($gid -and $members.ContainsKey($gid)) {
                    foreach ($mid in @($members[$gid])) {
                        if (-not [string]::IsNullOrEmpty([string]$mid)) { [void]$excludedIds.Add([string]$mid) }
                    }
                }
            }
            [pscustomobject]@{
                ExcludedIds = $excludedIds
                HasExcludedRoles = (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @()).Count -gt 0)
            }
        })
        $uncertain = $false
        $candidates = @(foreach ($user in $users) {
            $userId = [string]$user.id
            if ($syncIds.Contains($userId)) { continue }
            foreach ($scope in $policyScopes) {
                if ($scope.ExcludedIds.Contains($userId)) { continue }
                if ($scope.HasExcludedRoles) { $uncertain = $true }
                $user
                break
            }
        })
        if ($candidates.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No account whose name looks like a service or shared account falls in scope of an all-users policy.'
        }
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                Id=$row.User.id; User=$row.User.userPrincipalName; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        $rows = @(foreach ($row in $activity.Rows) {
            $bucket = Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn
            [pscustomobject]@{
                Account = $row.User.userPrincipalName
                'Last sign-in' = $(if ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } })
            }
        })
        $summary = "$(Format-CAInvCount $candidates.Count 'account') whose name looks like a service or shared account $(if ($candidates.Count -eq 1) { 'falls' } else { 'fall' }) in scope of an all-users policy, so $(if ($candidates.Count -eq 1) { 'it gets' } else { 'they get' }) the same requirements as people."
        if ($uncertain) { $summary += ' Some policies exclude directory roles that this check does not expand, so an account listed here may be excluded after all.' }
        Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'Each of these accounts is either confirmed as a regular user, or is excluded from the all-users policies and covered by a policy built for service or shared accounts.' -AffectedObjects $candidates -AffectedObjectType Users -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account scope review incomplete: $($_.Exception.Message)" }
}
