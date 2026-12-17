function Test-MpCAInvGovern01 {
    [MaesterTest(Id='MP.CA.Inv.Govern-01',Title='Exclusion surface',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Govern',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/conditional-access-exclusion',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $unread = [System.Collections.Generic.List[string]]::new()
        $signals = @(foreach ($policy in $policies) {
            if ($policy.state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) { $unread.Add("The policy '$($policy.displayName)' has an unknown state."); continue }
            $users = Get-CAInvProperty $policy 'conditions.users'
            $apps = Get-CAInvProperty $policy 'conditions.applications'
            if (-not $users -or -not $apps) { $unread.Add("The policy '$($policy.displayName)' has incomplete user or application conditions."); continue }
            $signal = [pscustomobject]@{
                PolicyId = $policy.id; PolicyName = $policy.displayName; State = $policy.state
                ExcludedUsers = @(Get-CAInvProperty $users 'excludeUsers' @() | Where-Object { $_ })
                ExcludedGroups = @(Get-CAInvProperty $users 'excludeGroups' @() | Where-Object { $_ })
                ExcludedRoles = @(Get-CAInvProperty $users 'excludeRoles' @() | Where-Object { $_ })
                ExcludedApplications = @(Get-CAInvProperty $apps 'excludeApplications' @() | Where-Object { $_ -and $_ -ne 'Office365' })
                Open = @(); Candidate = @()
            }
            if (($signal.ExcludedUsers.Count + $signal.ExcludedGroups.Count + $signal.ExcludedRoles.Count + $signal.ExcludedApplications.Count) -gt 0) { $signal }
        })
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Govern-01'
        $on = @($signals | Where-Object { $_.State -eq 'enabled' -and ($_.ExcludedUsers.Count + $_.ExcludedGroups.Count + $_.ExcludedRoles.Count) -gt 0 })
        $names = @{}
        if ($signals.Count -gt 0) {
            # The policies that are on come first: every lookup is a GET, so the number of names is capped.
            $ids = @(@($on) + @($signals) | ForEach-Object { @($_.ExcludedUsers) + @($_.ExcludedGroups) + @($_.ExcludedRoles) } | Select-Object -Unique)
            $names = Resolve-CAInvName -Id $ids -Max 60
        }
        $judged = @{}
        if ($on.Count -gt 0) {
            $syncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
            $emergency = @(Read-CAInvEmergencyAccount | ForEach-Object { [string]$_.id })
            $sync = @(Get-CAInvRoleHolderIds -RoleId $syncRole)
            $candidates = if ($emergency.Count -eq 0) { @(Get-CAInvEmergencyCandidateId) } else { @() }
            # A group in an active access review has an owner and an end date of its own.
            $reviewed = $null
            foreach ($item in @($on | ForEach-Object { foreach ($u in $_.ExcludedUsers) { , @('user', $u) }; foreach ($g in $_.ExcludedGroups) { , @('group', $g) }; foreach ($r in $_.ExcludedRoles) { , @('role', $r) } })) {
                $kind = $item[0]
                $id = [string]$item[1]
                if ($judged.ContainsKey($id)) { continue }
                $judged[$id] = 'Open'
                if ($accepted.Names.Contains($id) -or ($names[$id] -and $accepted.Names.Contains([string]$names[$id]))) { $judged[$id] = 'Accepted'; continue }
                if ($kind -eq 'role') { if ($id -eq $syncRole) { $judged[$id] = 'Allowed' }; continue }
                if ($kind -eq 'user') {
                    if ($id -in $emergency -or $id -in $sync) { $judged[$id] = 'Allowed' } elseif ($id -in $candidates) { $judged[$id] = 'Candidate' }
                    continue
                }
                try {
                    $group = Get-CAInvGroupMemberSet -GroupId $id
                    $others = @($group.Ids | Where-Object { $_ -notin $emergency -and $_ -notin $sync })
                    if ($group.Gone -or $others.Count -eq 0) { $judged[$id] = 'Allowed'; continue }
                    if ($null -eq $reviewed) {
                        $reviewed = @()
                        $license = Get-CAInvLicense
                        if ($license.EntraIdP2 -or $license.EntraIdGovernance) {
                            $reviewed = @(Read-CAInvGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0 |
                                Where-Object { [string](Get-CAInvProperty $_ 'status' '') -notin @('Completed', 'Completing', 'Stopping', 'AutoReviewed', 'AutoReviewing') } |
                                ForEach-Object { @(Get-CAInvProperty $_ 'scope.query' ''); @(Get-CAInvProperty $_ 'scope.resourceScopes' @()) | ForEach-Object { Get-CAInvProperty $_ 'query' '' } } | Where-Object { $_ })
                        }
                    }
                    if (@($reviewed | Where-Object { $_ -match "/groups/$([regex]::Escape($id))(/|$)" }).Count -gt 0) { $judged[$id] = 'Reviewed' }
                    elseif (@($others | Where-Object { $_ -notin $candidates }).Count -eq 0) { $judged[$id] = 'Candidate' }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $judged[$id] = 'Unread'
                    $reviewed = $null
                    $unread.Add($_.Exception.Message)
                }
            }
            foreach ($signal in $on) {
                $all = @($signal.ExcludedUsers) + @($signal.ExcludedGroups) + @($signal.ExcludedRoles)
                $signal.Open = @($all | Where-Object { $judged[[string]$_] -eq 'Open' })
                $signal.Candidate = @($all | Where-Object { $judged[[string]$_] -eq 'Candidate' })
            }
        }
        $maxRows = 20
        $sorted = @($signals | Sort-Object @{ Expression = { $_.Open.Count -eq 0 } }, @{ Expression = { $_.State -ne 'enabled' } }, PolicyName)
        $appNames = @{}
        foreach ($appId in @($sorted | Select-Object -First $maxRows | ForEach-Object { $_.ExcludedApplications } | Select-Object -Unique -First 20)) {
            if ([string]$appId -notmatch '^[0-9a-fA-F-]{36}$') { continue }
            try { $appNames[[string]$appId] = [string](Get-CAInvProperty @(Read-CAInvGraph "servicePrincipals?`$filter=appId eq '$appId'&`$select=displayName")[0] 'displayName' '') }
            catch { Write-Verbose "Application name lookup for $appId failed: $($_.Exception.Message)" }
        }
        function Get-ExclusionLabel {
            param($List, $Map)
            @(@($List) | ForEach-Object { if ($Map[[string]$_]) { $Map[[string]$_] } else { [string]$_ } })
        }
        $rows = @($sorted | ForEach-Object {
            $signal = $_
            [pscustomobject]@{
                Policy = $signal.PolicyName
                State = (Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $signal.PolicyName; state = $signal.State })).State
                'Not accounted for' = Get-ExclusionLabel $signal.Open $names
                'Excluded users' = Get-ExclusionLabel $signal.ExcludedUsers $names
                'Excluded groups' = Get-ExclusionLabel $signal.ExcludedGroups $names
                'Excluded roles' = Get-ExclusionLabel $signal.ExcludedRoles $names
                'Excluded apps' = Get-ExclusionLabel $signal.ExcludedApplications $appNames
            }
        })
        $open = @($on | Where-Object { $_.Open.Count -gt 0 })
        if ($open.Count -gt 0) {
            $count = @($open | ForEach-Object { $_.Open } | Select-Object -Unique).Count
            $affected = @($open | ForEach-Object { [pscustomobject]@{ id = $_.PolicyId; displayName = $_.PolicyName } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $open.Count 'policy' 'policies') that $(if ($open.Count -eq 1) { 'is' } else { 'are' }) on $(if ($open.Count -eq 1) { 'excludes' } else { 'exclude' }) $(Format-CAInvCount $count 'user, group or role' 'users, groups or roles') that nothing accounts for. Every exclusion is a place where the policy does not apply, so each needs an owner, a reason and an end date.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'item')$($accepted.Note)" -Table $rows -MaxRows $maxRows -Expected "Every excluded user, group and role is an emergency account or Directory Synchronization Account, is in an active access review, or is documented and accepted: add 'MP.CA.Inv.Govern-01|<id or name>=yyyy-MM-dd' to CAInventory.AcceptedFindings." -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $signals
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if (@($on | Where-Object { $_.Candidate.Count -gt 0 }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "The only exclusions that nothing accounts for are permanent Global Administrators. No emergency accounts are configured, so it cannot be told whether these are. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.$($accepted.Note)" -Table $rows -MaxRows $maxRows
        }
        $text = if ($on.Count -eq 0) { 'No policy that is on excludes users, groups or roles.' } else { "Every user, group and role that $(Format-CAInvCount $on.Count 'policy' 'policies') $(if ($on.Count -eq 1) { 'excludes' } else { 'exclude' }) is accounted for: an emergency account, a Directory Synchronization Account, a group without other members or in an active access review, or accepted by you." }
        Complete-CAInvTest -Passed $true -Summary "$text$(if (@($signals | Where-Object { $_.ExcludedApplications.Count -gt 0 }).Count -gt 0) { ' MP.CA.Inv.Foundation-12 judges the excluded applications.' })$($accepted.Note)" -Table $rows -MaxRows $maxRows -Evidence $signals
    }
    catch { Complete-CAInvTest -Investigate -Summary "The exclusion surface could not be assessed: $($_.Exception.Message)" }
}
