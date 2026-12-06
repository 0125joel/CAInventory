function Test-MpCAInvIdentity03 {
    [MaesterTest(Id='MP.CA.Inv.Identity-03',Title="User within 'All users' scope is not MFA-capable",Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Control='cis-m365:5.2.3.4',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object {
            $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
        })
        if ($policies.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled all-users CA policies apply to this cross-check.' }
        $users = @(Read-CAInvIdentityUser | Where-Object { $_.userType -eq 'Member' -and $_.accountEnabled })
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
                Id = $policy.id
                ExcludedIds = $excludedIds
                HasExcludedRoles = (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @()).Count -gt 0)
            }
        })
        $unknown = [System.Collections.Generic.List[object]]::new()
        $candidates = @(foreach ($user in $users) {
            $userId = [string]$user.id
            if ($syncIds.Contains($userId)) { continue }
            foreach ($scope in $policyScopes) {
                if ($scope.ExcludedIds.Contains($userId)) { continue }
                if ($scope.HasExcludedRoles) { $unknown.Add("Role exclusions unresolved for $($user.id) in $($scope.Id).") }
                $detail = $regById[$userId]
                if (-not $detail -or $null -eq $detail.isMfaCapable) { $unknown.Add("Registration missing for $($user.id)."); continue }
                if (-not $detail.isMfaCapable) { $user; break }
            }
        })
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                Id=$row.User.id; User=$row.User.userPrincipalName; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        if ($evidence.Count -gt 0 -or $unknown.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Review non-MFA-capable in-scope members, allowing for report latency; dormant accounts remain cleanup items. Activity window is 90 days. $(@($unknown | Select-Object -Unique) -join ' ')" -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'Every measured enabled member in all-users CA scope, excluding sync identities and confirmed direct/transitive exclusions, is MFA-capable. Registration capability is not enforcement assurance.' -Evidence ([pscustomobject]@{ Members=$users.Count; Policies=$policies.Count })
    }
    catch { Complete-CAInvTest -Investigate -Summary "MFA capability cross-check incomplete: $($_.Exception.Message)" }
}
