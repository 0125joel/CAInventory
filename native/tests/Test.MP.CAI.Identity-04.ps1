function Test-MpCaiIdentity04 {
    [MaesterTest(Id='MP.CAI.Identity-04',Title="Service account (heuristic) within 'All users' scope",Severity='Medium',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object {
            $_.state -eq 'enabled' -and @(Get-CaiProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
        })
        if ($policies.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No enabled all-users CA policies apply to this cross-check.' }
        $users = @(Read-CaiIdentityUser | Where-Object {
            $_.userType -eq 'Member' -and $_.accountEnabled -and
            "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        $roles = @(Read-CaiIdentityRole -IncludeEligible)
        $syncIds = @($roles | Where-Object { $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or $_.roleName -eq 'Directory Synchronization Accounts' } | ForEach-Object principalId)
        $groupIds = @(foreach ($policy in $policies) { Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() })
        $members = Read-CaiIdentityMembership -GroupIds $groupIds
        $uncertain = $false
        $candidates = @(foreach ($user in $users) {
            if ($user.id -in $syncIds) { continue }
            foreach ($policy in $policies) {
                if ($user.id -in @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())) { continue }
                $excluded = $false
                foreach ($id in @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @())) {
                    if ($user.id -in $members[$id]) { $excluded = $true; break }
                }
                if ($excluded) { continue }
                if (@(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @()).Count -gt 0) { $uncertain = $true }
                $user
                break
            }
        })
        if ($candidates.Count -eq 0) {
            return Complete-CaiTest -Passed $true -Summary 'No name-heuristic service/shared candidates remain within measured all-users scope after direct/transitive exclusions and sync-account removal. This is not a complete service-account inventory.'
        }
        $activity = Get-CaiIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                Id=$row.User.id; User=$row.User.userPrincipalName; LastSignIn=$row.LastSignIn
                ActivityClassification=$(if (-not $activity.HasActivityData) { 'unknown' } elseif ($null -ne $row.LastSignIn -and $row.LastSignIn -ge [datetimeoffset]::UtcNow.AddDays(-90)) { 'active' } else { 'dormant/cleanup' })
            }
        })
        Complete-CaiTest -Investigate -Summary "Confirm purpose and interactive sign-in requirements for heuristic candidates; dormant accounts are cleanup rather than immediate rollout blockers. Activity window is 90 days. Unresolved role exclusions: $uncertain." -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Service-account scope review incomplete: $($_.Exception.Message)" }
}
