function Test-MpCaiIdentity03 {
    [MaesterTest(Id='MP.CAI.Identity-03',Title="User within 'All users' scope is not MFA-capable",Severity='High',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object {
            $_.state -eq 'enabled' -and @(Get-CaiProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
        })
        if ($policies.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No enabled all-users CA policies apply to this cross-check.' }
        $users = @(Read-CaiIdentityUser | Where-Object { $_.userType -eq 'Member' -and $_.accountEnabled })
        $roles = @(Read-CaiIdentityRole -IncludeEligible)
        $syncIds = @($roles | Where-Object { $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or $_.roleName -eq 'Directory Synchronization Accounts' } | ForEach-Object principalId)
        $registration = @(Read-CaiGraph -Uri 'reports/authenticationMethods/userRegistrationDetails' -ApiVersion v1.0)
        $regById = @{}
        foreach ($row in $registration) { $regById[[string]$row.id] = $row }
        $groupIds = @(foreach ($policy in $policies) { Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() })
        $members = Read-CaiIdentityMembership -GroupIds $groupIds
        $unknown = @()
        $candidates = @(foreach ($user in $users) {
            if ($user.id -in $syncIds) { continue }
            foreach ($policy in $policies) {
                if ($user.id -in @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())) { continue }
                $excluded = $false
                foreach ($id in @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @())) {
                    if ($user.id -in $members[$id]) { $excluded = $true; break }
                }
                if ($excluded) { continue }
                $excludedRoles = @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())
                if ($excludedRoles.Count -gt 0) { $unknown += "Role exclusions unresolved for $($user.id) in $($policy.id)." }
                $detail = $regById[[string]$user.id]
                if (-not $detail -or $null -eq $detail.isMfaCapable) { $unknown += "Registration missing for $($user.id)."; continue }
                if (-not $detail.isMfaCapable) { $user; break }
            }
        })
        $activity = Get-CaiIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                Id=$row.User.id; User=$row.User.userPrincipalName; LastSignIn=$row.LastSignIn
                ActivityClassification=$(if (-not $activity.HasActivityData) { 'unknown' } elseif ($null -ne $row.LastSignIn -and $row.LastSignIn -ge [datetimeoffset]::UtcNow.AddDays(-90)) { 'active' } else { 'dormant/cleanup' })
            }
        })
        if ($evidence.Count -gt 0 -or $unknown.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "Review non-MFA-capable in-scope members, allowing for report latency; dormant accounts remain cleanup items. Activity window is 90 days. $(@($unknown | Select-Object -Unique) -join ' ')" -Evidence $evidence
        }
        Complete-CaiTest -Passed $true -Summary 'Every measured enabled member in all-users CA scope, excluding sync identities and confirmed direct/transitive exclusions, is MFA-capable. Registration capability is not enforcement assurance.' -Evidence ([pscustomobject]@{ Members=$users.Count; Policies=$policies.Count })
    }
    catch { Complete-CaiTest -Investigate -Summary "MFA capability cross-check incomplete: $($_.Exception.Message)" }
}
