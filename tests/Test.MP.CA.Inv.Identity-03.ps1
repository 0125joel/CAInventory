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
            foreach ($roleId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })) {
                foreach ($holder in @(Get-CAInvRoleHolderIds -RoleId $roleId)) { [void]$excludedIds.Add([string]$holder) }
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
            }
        })
        $missingRegistration = [System.Collections.Generic.HashSet[string]]::new()
        $candidates = @(foreach ($user in $users) {
            $userId = [string]$user.id
            if ($syncIds.Contains($userId)) { continue }
            foreach ($scope in $policyScopes) {
                if ($scope.ExcludedIds.Contains($userId)) { continue }
                $detail = $regById[$userId]
                if (-not $detail -or $null -eq $detail.isMfaCapable) { [void]$missingRegistration.Add($userId); continue }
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
        if ($evidence.Count -gt 0 -or $missingRegistration.Count -gt 0) {
            $parts = @()
            if ($evidence.Count -gt 0) { $parts += "$(Format-CAInvCount $evidence.Count 'member') cannot do MFA yet, so $(if ($evidence.Count -eq 1) { 'that member gets' } else { 'they get' }) stuck once an all-users policy requires MFA." }
            if ($missingRegistration.Count -gt 0) { $parts += "$(Format-CAInvCount $missingRegistration.Count 'member') $(if ($missingRegistration.Count -eq 1) { 'has' } else { 'have' }) no registration data, so MFA readiness is unknown." }
            # Every member counts (CIS 5.2.3.4); the ones in use come first, because they get stuck first.
            $rows = @(foreach ($row in @($activity.Rows | Sort-Object @{ Expression = { if ($_.LastSignIn) { $_.LastSignIn } else { [datetimeoffset]::MinValue } }; Descending = $true }, @{ Expression = { $_.User.userPrincipalName } })) {
                $bucket = Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn
                [pscustomobject]@{
                    Member = $row.User.userPrincipalName
                    'Last sign-in' = $(if ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                    Activity = $(switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } })
                }
            })
            if ($evidence.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary ($parts -join ' ') }
            $activeCount = @($evidence | Where-Object ActivityClassification -eq 'active').Count
            if ($activity.HasActivityData) { $parts += "$activeCount of them signed in during the last 90 days." }
            return Complete-CAInvTest -Passed $false -Summary ($parts -join ' ') -Table $rows -Expected 'Every enabled member in scope of an all-users policy can do MFA. Ask these members to register a method, or clean up the accounts that are no longer used, before a policy requires MFA.' -AffectedObjects $candidates -AffectedObjectType Users -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'Every enabled member who falls in scope of an all-users policy can do MFA.' -Evidence ([pscustomobject]@{ Members=$users.Count; Policies=$policies.Count })
    }
    catch { Complete-CAInvTest -Investigate -Summary "MFA capability cross-check incomplete: $($_.Exception.Message)" }
}
