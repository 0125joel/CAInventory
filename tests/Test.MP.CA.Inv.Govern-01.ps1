function Test-MpCAInvGovern01 {
    [MaesterTest(Id='MP.CA.Inv.Govern-01',Title='Every exclusion in CA is accounted for',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Govern',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/conditional-access-exclusion',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'AccessReview.Read.All'
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $unread = [System.Collections.Generic.List[string]]::new()
        $signals = @(foreach ($policy in $policies) {
            # A state that this pack does not know is not 'on' here; Resolve-CAInvUnknownSetting reads the policy both ways.
            if (-not (Get-CAInvProperty $policy 'state')) { $unread.Add("The policy '$($policy.displayName)' has no state."); continue }
            $users = Get-CAInvProperty $policy 'conditions.users'
            $apps = Get-CAInvProperty $policy 'conditions.applications'
            if (-not $users -or -not $apps) { $unread.Add("The policy '$($policy.displayName)' has incomplete user or application conditions."); continue }
            $excludedUsers = @(Get-CAInvProperty $users 'excludeUsers' @() | Where-Object { $_ })
            $guestTypeNames = Get-CAInvGuestTypeNames
            $guestTenants = [string](Get-CAInvProperty $users 'excludeGuestsOrExternalUsers.externalTenants.membershipKind' '') -notin @('all', '')
            $excludedGuests = @(
                if ($excludedUsers -contains 'GuestsOrExternalUsers') { 'All guest and external users' }
                foreach ($type in @(([string](Get-CAInvProperty $users 'excludeGuestsOrExternalUsers.guestOrExternalUserTypes' '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })) {
                    "$(if ($guestTypeNames.Contains($type)) { $guestTypeNames[$type] } else { $type })$(if ($guestTenants) { ' (specific tenants)' })"
                }
            )
            $signal = [pscustomobject]@{
                PolicyId = $policy.id; PolicyName = $policy.displayName; State = $policy.state; Promoted = [bool](Get-CAInvProperty $policy 'caiInvPromoted' $false)
                ExcludedUsers = @($excludedUsers | Where-Object { $_ -ne 'GuestsOrExternalUsers' })
                ExcludedGuests = $excludedGuests
                ExcludedGroups = @(Get-CAInvProperty $users 'excludeGroups' @() | Where-Object { $_ })
                ExcludedRoles = @(Get-CAInvProperty $users 'excludeRoles' @() | Where-Object { $_ })
                ExcludedApplications = @(
                    Get-CAInvProperty $apps 'excludeApplications' @() | Where-Object { $_ }
                    if (Test-CAInvPolicyFiltersAppsOut $policy) { "Apps that match the filter: $([string](Get-CAInvProperty $apps 'applicationFilter.rule' ''))" }
                )
                Open = @(); Candidate = @()
            }
            if (($signal.ExcludedUsers.Count + $signal.ExcludedGuests.Count + $signal.ExcludedGroups.Count + $signal.ExcludedRoles.Count + $signal.ExcludedApplications.Count) -gt 0) { $signal }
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
        $why = @{}
        # Learn (accessreviews-scope-concept): a review covers a group fully only when it is not limited to guests or
        # to inactive users. Returns the group queries of a review definition that count.
        function Get-CountedReviewQuery {
            param($Definition)
            $scope = Get-CAInvProperty $Definition 'scope' $null
            if (-not $scope) { return }
            function Test-InactiveScope($item) { [string](Get-CAInvProperty $item '@odata.type' '') -like '*accessReviewInactiveUsersQueryScope' -or [string](Get-CAInvProperty $item 'inactiveDuration' '') }
            function Test-GuestQuery($query) { [uri]::UnescapeDataString([string]$query) -match "(?i)userType\s+eq\s+'Guest'" }
            # The principal queries Learn lists for all users; a query for one user or with a filter covers only some.
            $everyone = '(?i)^((/v1\.0|/beta)?/users|\./members(/microsoft\.graph\.user)?)/?$'
            if (Test-InactiveScope $scope) { return }
            $principals = @(Get-CAInvProperty $scope 'principalScopes' @() | Where-Object { $_ })
            if ($principals.Count -gt 0 -and @($principals | Where-Object { $type = [string](Get-CAInvProperty $_ 'scopeType' ''); if ($type) { $type -eq 'allUsers' } else { -not (Test-InactiveScope $_) -and [string](Get-CAInvProperty $_ 'query' '') -match $everyone } }).Count -eq 0) { return }
            @(@(Get-CAInvProperty $scope 'query' '') + @(@(Get-CAInvProperty $scope 'resourceScopes' @()) | ForEach-Object { Get-CAInvProperty $_ 'query' '' })) | Where-Object { $_ -and -not (Test-GuestQuery $_) }
        }
        if ($on.Count -gt 0) {
            $syncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
            $lookupError = ''
            $emergency = @()
            $sync = @()
            $candidates = @()
            $emergencyRead = $false
            try { $emergency = @(Read-CAInvEmergencyAccount | ForEach-Object { [string]$_.id }); $emergencyRead = $true }
            catch { if (-not (Test-CAInvReadError $_)) { throw }; if (-not $lookupError) { $lookupError = [string]$_.Exception.Message } }
            try { $sync = @(Get-CAInvRoleHolderIds -RoleId $syncRole) }
            catch { if (-not (Test-CAInvReadError $_)) { throw }; if (-not $lookupError) { $lookupError = [string]$_.Exception.Message } }
            if ($emergencyRead -and $emergency.Count -eq 0) {
                try { $candidates = @(Get-CAInvEmergencyCandidateId) }
                catch { if (-not (Test-CAInvReadError $_)) { throw }; if (-not $lookupError) { $lookupError = [string]$_.Exception.Message } }
            }
            # A group in an active access review has an owner and an end date of its own.
            $reviewed = $null
            foreach ($item in @($on | ForEach-Object { foreach ($u in $_.ExcludedUsers) { , @('user', $u) }; foreach ($g in $_.ExcludedGroups) { , @('group', $g) }; foreach ($r in $_.ExcludedRoles) { , @('role', $r) } })) {
                $kind = $item[0]
                $id = [string]$item[1]
                if ($judged.ContainsKey($id)) { continue }
                $judged[$id] = 'Open'
                if ($accepted.Names.Contains($id) -or ($names[$id] -and $accepted.Names.Contains([string]$names[$id]))) { $judged[$id] = 'Accepted'; continue }
                if ($kind -eq 'role') {
                    # An excluded custom role (Microsoft Learn) or deleted role excludes nobody, as a deleted group does.
                    $roleKind = Get-CAInvPolicyRoleKind -RoleId $id
                    if ($id -eq $syncRole -or $roleKind -in 'Custom', 'Gone') {
                        $judged[$id] = 'Allowed'
                        $why[$id] = if ($id -eq $syncRole) { 'Sync account role' } elseif ($roleKind -eq 'Custom') { 'Custom role: excludes nobody' } else { 'Deleted role: excludes nobody' }
                    }
                    elseif ($roleKind -eq 'Unknown') { $judged[$id] = 'Unread'; $unread.Add("The definition of role $id could not be read, so it is not known whether the exclusion works.") }
                    continue
                }
                if ($kind -eq 'user') {
                    if ($id -in $emergency -or $id -in $sync) {
                        $judged[$id] = 'Allowed'
                        $why[$id] = if ($id -in $emergency) { 'Emergency account' } else { 'Sync account' }
                    }
                    elseif ($id -in $candidates) { $judged[$id] = 'Candidate' }
                    elseif ($lookupError) { $judged[$id] = 'Unread'; $unread.Add($lookupError) }
                    continue
                }
                try {
                    $group = Get-CAInvGroupMemberSet -GroupId $id
                    $others = @($group.Ids | Where-Object { $_ -notin $emergency -and $_ -notin $sync })
                    if ($group.Gone -or $others.Count -eq 0) {
                        $judged[$id] = 'Allowed'
                        $why[$id] = if ($group.Gone) { 'Deleted group' } elseif (@($group.Ids).Count -eq 0) { 'Empty group' } else { 'Only emergency or sync accounts' }
                        continue
                    }
                    if ($null -eq $reviewed) {
                        $reviewed = @()
                        $license = Get-CAInvLicense
                        if ($license.EntraIdP2 -or $license.EntraIdGovernance) {
                            $reviewed = @(Read-CAInvGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0 |
                                Where-Object { [string](Get-CAInvProperty $_ 'status' '') -notin @('Completed', 'Completing', 'Stopping', 'AutoReviewed', 'AutoReviewing') } |
                                ForEach-Object { Get-CountedReviewQuery -Definition $_ } | Where-Object { $_ })
                        }
                    }
                    if (@($reviewed | Where-Object { $_ -match "/groups/$([regex]::Escape($id))(/|$)" }).Count -gt 0) { $judged[$id] = 'Reviewed' }
                    elseif ($lookupError) { $judged[$id] = 'Unread'; $unread.Add($lookupError) }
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
        $appNames = @{ Office365 = 'Office 365'; MicrosoftAdminPortals = 'Microsoft Admin Portals' }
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
                State = (Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $signal.PolicyName; state = $signal.State; caiInvPromoted = $signal.Promoted })).State
                'Not accounted for' = Get-ExclusionLabel $signal.Open $names
                'Excluded users' = Get-ExclusionLabel $signal.ExcludedUsers $names
                'Excluded groups' = Get-ExclusionLabel $signal.ExcludedGroups $names
                'Excluded roles' = Get-ExclusionLabel $signal.ExcludedRoles $names
                'Excluded guests' = @($signal.ExcludedGuests)
                'Excluded apps' = Get-ExclusionLabel $signal.ExcludedApplications $appNames
            }
        })
        # A column that is empty in every row only makes the table wider.
        $columns = @('Policy', 'State') + @('Not accounted for', 'Excluded users', 'Excluded groups', 'Excluded roles', 'Excluded guests', 'Excluded apps' | Where-Object { $column = $_; @($rows | Where-Object { @($_.$column | Where-Object { $_ }).Count -gt 0 }).Count -gt 0 })
        if ($rows.Count -gt 0) { $rows = @($rows | Select-Object $columns) }

        # One row per excluded object of the policies that are on: what it is, what the check found and where it is excluded.
        $verdictText = @{ Open = 'Not accounted for'; Candidate = 'Maybe an emergency account'; Unread = 'Not checked'; Accepted = 'Accepted by you'; Reviewed = 'In an access review' }
        $rank = @{ Open = 0; Candidate = 1; Unread = 2; Accepted = 3; Reviewed = 4; Allowed = 5 }
        $excluded = @(foreach ($signal in $on) {
                foreach ($id in $signal.ExcludedUsers) { [pscustomobject]@{ Id = [string]$id; Type = 'User'; Policy = $signal.PolicyName } }
                foreach ($id in $signal.ExcludedGroups) { [pscustomobject]@{ Id = [string]$id; Type = 'Group'; Policy = $signal.PolicyName } }
                foreach ($id in $signal.ExcludedRoles) { [pscustomobject]@{ Id = [string]$id; Type = 'Role'; Policy = $signal.PolicyName } }
            })
        $objects = @($excluded | Group-Object Id | ForEach-Object {
                $id = [string]$_.Name
                [pscustomobject]@{ Id = $id; Name = [string](@(Get-ExclusionLabel $id $names)[0]); Type = $_.Group[0].Type; Judged = [string]$judged[$id]; Policies = @($_.Group.Policy) }
            } | Sort-Object { $rank[$_.Judged] }, Name)
        $objectRows = @($objects | ForEach-Object { [pscustomobject]@{ Excluded = $_.Name; Type = $_.Type; Result = $(if ($_.Judged -eq 'Allowed') { $why[$_.Id] } else { $verdictText[$_.Judged] }); 'Excluded from' = $_.Policies } })

        $evidencePolicies = @($policies | Where-Object { $_.id -in @($signals.PolicyId) })
        if ($evidencePolicies.Count -eq 0) { $evidencePolicies = $policies }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $evidencePolicies); exclusions = $signals; judged = $judged; accessReviewQueries = $reviewed })
        $facts = [ordered]@{}
        if ($unread.Count -gt 0) { $facts['Not read'] = ([string](Format-CAInvUnreadNote -Reasons $unread -Singular 'item')).Trim() }
        if ($accepted.Note) { $facts['Accepted entries'] = ([string]$accepted.Note).Trim() }
        if (@($signals | Where-Object { $_.ExcludedApplications.Count -gt 0 }).Count -gt 0) { $facts['Excluded apps'] = 'MP.CA.Inv.Foundation-12 judges the excluded applications.' }
        if (@($signals | Where-Object { $_.ExcludedGuests.Count -gt 0 }).Count -gt 0) { $facts['Excluded guests'] = 'MP.CA.Inv.Identity-21 and MP.CA.Inv.Identity-23 judge MFA for the excluded guest and external users.' }
        $common = @{ PolicyTable = $rows; Table = $objectRows; MaxRows = $maxRows; Fact = $facts; Evidence = $evidence }

        $open = @($on | Where-Object { $_.Open.Count -gt 0 })
        if ($open.Count -gt 0) {
            $gapObjects = @($objects | Where-Object Judged -EQ 'Open')
            $count = @($open | ForEach-Object { $_.Open } | Select-Object -Unique).Count
            $affected = @($open | ForEach-Object { [pscustomobject]@{ id = $_.PolicyId; displayName = $_.PolicyName } })
            $users = @($gapObjects | Where-Object Type -EQ 'User' | ForEach-Object Name)
            $groups = @($gapObjects | Where-Object Type -EQ 'Group' | ForEach-Object Name)
            $roles = @($gapObjects | Where-Object Type -EQ 'Role' | ForEach-Object Name)
            $review = 'under **ID Governance** > **Access Reviews** > **New access review**, scope **Everyone**, repeating (needs Entra ID P2 or ID Governance).'
            $maybe = @($objects | Where-Object Judged -EQ 'Candidate').Count -gt 0
            $reviewNote = if ($groups.Count -gt 0) { '' } else { " Create an access review for it $review" }
            # At most six steps: with every cause at once, users and roles share one.
            $combine = $users.Count -gt 0 -and $roles.Count -gt 0 -and $groups.Count -gt 0 -and $maybe -and $unread.Count -gt 0
            $steps = @(
                "Go to **Entra ID** > **Conditional Access** > **Policies**, open $(Format-CAInvFixName @($open | ForEach-Object PolicyName)) and remove the exclusions that nobody needs."
                if ($groups.Count -gt 0) { "For a needed group, $(Format-CAInvFixName $groups), create an access review $review" }
                if ($combine) { "Put a needed user, $(Format-CAInvFixName $users), in a group with such an access review and exclude the group instead. Replace the excluded role $(Format-CAInvFixName $roles) with such a group too." }
                else {
                    if ($users.Count -gt 0) { "Put a needed user, $(Format-CAInvFixName $users), in a group$(if ($groups.Count -gt 0) { ' with such an access review' }) and exclude the group instead.$reviewNote" }
                    if ($roles.Count -gt 0) { "Replace the excluded role $(Format-CAInvFixName $roles) with a group that has an access review: everyone who gets the role skips the policy." }
                }
                if ($maybe) { 'Are the rows marked **Maybe an emergency account** your emergency accounts? Then set them in `CAInventory.EmergencyAccountUpn`.' }
                if ($unread.Count -gt 0) { "Not everything was read. Give the account or app that runs Maester $(@($permission | ForEach-Object { '`{0}`' -f $_ }) -join ', '), and run the test again." }
                "To keep one as it is, write down owner, reason and end date, and add ``MP.CA.Inv.Govern-01|$($gapObjects[0].Id)=yyyy-MM-dd`` (one per object, id or name) to ``CAInventory.AcceptedFindings``. It is valid for 365 days."
            )
            $fix = Format-CAInvFix -Goal 'give every excluded user, group and role in the table an owner, or remove the exclusion.' -Steps $steps -WatchOut @(
                'Without the exclusion the policy applies to these accounts at once. Check with **What If** first.'
                'Do not remove your emergency accounts or the Directory Synchronization Accounts.'
            ) -Link ([ordered]@{ 'Manage users excluded from Conditional Access policies' = 'https://learn.microsoft.com/en-us/entra/id-governance/conditional-access-exclusion' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $open.Count 'policy' 'policies') that $(if ($open.Count -eq 1) { 'is' } else { 'are' }) on $(if ($open.Count -eq 1) { 'excludes' } else { 'exclude' }) $(Format-CAInvCount $count 'user, group or role' 'users, groups or roles') that nothing accounts for." -Expected 'Every excluded user, group and role is an emergency account or Directory Synchronization Account, is in an active access review, or is accepted in CAInventory.AcceptedFindings.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if (@($on | Where-Object { $_.Candidate.Count -gt 0 }).Count -gt 0) {
            $fix = Get-CAInvSettingFix -Name 'CAInventory.EmergencyAccountUpn' -Example '["breakglass1@contoso.onmicrosoft.com"]' -Goal 'tell the check which accounts are your emergency accounts.'
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'The only exclusions that nothing accounts for are Global Administrators, and no emergency accounts are configured.' -Fix $fix @common
        }
        $text = if ($on.Count -eq 0) { 'No policy that is on excludes users, groups or roles.' } else { "Every exclusion of the $(Format-CAInvCount $on.Count 'policy that is on' 'policies that are on') is accounted for." }
        Complete-CAInvTest -Passed $true -Summary $text -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "The exclusion surface could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
