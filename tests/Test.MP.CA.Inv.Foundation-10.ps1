function Test-MpCAInvFoundation10 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-10',Title='Microsoft-managed CA policies',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $managed = @(foreach ($policy in $policies) {
            $origin = $null
            if ($policy.displayName -like 'Microsoft-managed:*') { $origin = 'Microsoft-managed name prefix (Learn)' }
            if ($origin) { [pscustomobject]@{ Policy=$policy; Origin=$origin } }
        })
        if ($managed.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No policy has a name that starts with Microsoft-managed:, so there is no Microsoft-managed policy to judge.' -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix: there is no Microsoft-managed policy.'
        }
        $restricting = @(foreach ($entry in $managed) {
            $policy = $entry.Policy
            # Microsoft switches its own report-only policies on by itself, so the exclusion must be there before that.
            $switchesOn = $policy.state -eq 'enabledForReportingButNotEnforced' -and $policy.displayName -like 'Microsoft-managed:*'
            if ($policy.state -ne 'enabled' -and -not $switchesOn) { continue }
            # First where the policy applies: a user action, an authentication context or target None does not stop a sign-in.
            if ((Get-CAInvPolicyTarget -Policy $policy).Kind -in 'Action', 'Context', 'None') { continue }
            $policy
        })
        $accounts = if ($restricting.Count -gt 0) { @(Read-CAInvEmergencyAccount) } else { @() }
        $excludedBy = @{}
        foreach ($policy in $restricting) { $excludedBy[[string]$policy.id] = Get-CAInvPolicyExcludedId -Policy $policy }
        # A policy that does not include the account (agents, guests, workload identities, another group) can never block it.
        # Only a policy that is on decides; what is not known about one in report-only is a fact.
        $unread = [System.Collections.Generic.List[string]]::new()
        $unreadOff = [System.Collections.Generic.List[string]]::new()
        $scope = @{}
        $exposure = @(foreach ($account in $accounts) {
            $scope[$account.id] = [System.Collections.Generic.List[object]]::new()
            foreach ($policy in $restricting) {
                try {
                    try { $includes = Test-CAInvPolicyIncludesUser -Policy $policy -UserId $account.id }
                    catch {
                        # An account that is already excluded needs no answer on the groups that include it: in scope and excluded.
                        if (-not (Test-CAInvReadError $_) -or -not $excludedBy[[string]$policy.id].Ids.Contains([string]$account.id)) { throw }
                        $includes = $true
                    }
                    if (-not $includes) { continue }
                    $scope[$account.id].Add($policy)
                    $excludedIds = $excludedBy[[string]$policy.id]
                    if ($excludedIds.Ids.Contains([string]$account.id)) { continue }
                    $doubt = Get-CAInvExclusionDoubt -Excluded $excludedIds -UserId ([string]$account.id)
                    if ($doubt) { throw $doubt }
                    [pscustomobject]@{
                        User=$account.userPrincipalName; Policy=$policy.displayName; PolicyId=[string]$policy.id
                        State=$policy.state
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    if ($policy.state -eq 'enabled') { $unread.Add($_.Exception.Message) } else { $unreadOff.Add("$($policy.displayName): $($_.Exception.Message)") }
                }
            }
        })
        $notApplicable = ($accounts.Count -gt 0 -and @($accounts | Where-Object { @($scope[$_.id]).Count -gt 0 }).Count -eq 0)
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence @($managed | ForEach-Object Policy)); emergencyAccounts = @($accounts | ForEach-Object { [pscustomobject]@{ id = $_.id; userPrincipalName = $_.userPrincipalName } }); emergencyExposure = $exposure })
        $link = [ordered]@{ 'Microsoft-managed policies' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies' }
        $definite = @($exposure)
        $enabledGaps = @($definite | Where-Object { $_.State -eq 'enabled' })
        $waitingGaps = @($definite | Where-Object { $_.State -ne 'enabled' })
        # Counted by id: two policies with the same name are two policies, shown by name.
        $waitingPolicies = @($waitingGaps | Group-Object PolicyId | ForEach-Object { $_.Group[0].Policy })
        $waitingAccounts = @($waitingGaps | ForEach-Object { $_.User } | Select-Object -Unique)
        $waitingNote = if ($waitingGaps.Count -gt 0) { "$(Format-CAInvCount $waitingAccounts.Count 'emergency account') $(if ($waitingAccounts.Count -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $waitingPolicies.Count 'Microsoft-managed policy' 'Microsoft-managed policies') that $(if ($waitingPolicies.Count -eq 1) { 'is' } else { 'are' }) still in report-only; exclude $(if ($waitingAccounts.Count -eq 1) { 'it' } else { 'them' }) before Microsoft switches $(if ($waitingPolicies.Count -eq 1) { 'it' } else { 'them' }) on." } else { '' }
        $gapRows = @($definite | Sort-Object Policy, User | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.User; Policy = $_.Policy; Problem = $(if ($_.State -eq 'enabled') { 'Not excluded' } else { 'Not excluded; report-only now, but Microsoft can switch it on' }) } })
        if ($enabledGaps.Count -gt 0) {
            $policyNames = @($enabledGaps | Group-Object PolicyId | ForEach-Object { $_.Group[0].Policy })
            $affected = @($restricting | Where-Object { [string]$_.id -in @($enabledGaps.PolicyId) })
            $accountCount = @($enabledGaps | ForEach-Object { $_.User } | Select-Object -Unique).Count
            $names = @(@($enabledGaps) + @($waitingGaps) | Group-Object PolicyId | ForEach-Object { $_.Group[0].Policy })
            $who = Format-CAInvFixName @($definite | ForEach-Object User)
            $fix = Format-CAInvFix -Goal "exclude $who from $(Format-CAInvFixName $names)." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.'
                'Select **Edit**. A managed policy lets you change only its state and exclusions.'
                'Exclude the accounts, directly or through a group, and save.'
                'If your own policy already asks the same, you can set the managed one to **Off** instead. It stays off.'
            ) -WatchOut $(if ($waitingGaps.Count -gt 0) { 'Do the report-only policies too: Microsoft can switch those on.' }) -Link $link
            $facts = [ordered]@{
                'Report-only' = $waitingNote
                'Not checked' = ([string](Format-CAInvUnreadNote -Reasons $unread -Singular 'policy check')).Trim()
            }
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $accountCount 'emergency account') $(if ($accountCount -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $policyNames.Count 'policy' 'policies') that $(if ($policyNames.Count -eq 1) { 'is' } else { 'are' }) on. What $(if ($policyNames.Count -eq 1) { 'it asks or blocks' } else { 'they ask or block' }) also applies to $(if ($accountCount -eq 1) { 'that account' } else { 'those accounts' })." -Table $gapRows -Fact $facts -Expected 'Every emergency account is excluded, directly, through a role or through a group, from each enabled Microsoft-managed policy.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $reportOnly = @($managed | Where-Object { $_.Policy.state -eq 'enabledForReportingButNotEnforced' })
        $noAccounts = ($restricting.Count -gt 0 -and $accounts.Count -eq 0)
        $restrictingOn = @($restricting | Where-Object { $_.state -eq 'enabled' })
        $rows = @($managed | Sort-Object { $_.Policy.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            $review = @(
                if ($_.Policy.state -eq 'enabledForReportingButNotEnforced' -and $_.Policy.displayName -like 'Microsoft-managed:*') { 'Report-only: Microsoft can switch a Microsoft-managed policy on by itself, usually 30 days or more after it was introduced' }
                if ($noAccounts -and $_.Policy.state -ne 'disabled') { 'No emergency account configured to check' }
            ) -join '; '
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Recognized = 'Microsoft-managed name'; Review = $review }
        })
        $affected = @($managed | ForEach-Object { $_.Policy })
        if ($noAccounts -and $restrictingOn.Count -gt 0) {
            $fix = Get-CAInvSettingFix -Name 'CAInventory.EmergencyAccountUpn' -Example '["breakglass@contoso.onmicrosoft.com"]' -Goal 'tell the check which accounts are your emergency accounts.'
            return Complete-CAInvTest -Investigate -Undecided -Summary "$(Format-CAInvCount $restricting.Count 'Microsoft-managed policy' 'Microsoft-managed policies') can restrict sign-in, but no emergency account is configured, so the exclusions could not be checked." -Table $rows -Evidence $evidence -Fix $fix
        }
        $waiting = @($reportOnly | Where-Object { $_.Policy.displayName -like 'Microsoft-managed:*' }).Count
        $reportNote = if ($waiting -gt 0) { "$waiting $(if ($waiting -eq 1) { 'is' } else { 'are' }) still in report-only and can be switched on by Microsoft; set $(if ($waiting -eq 1) { 'it' } else { 'them' }) to Off if you do not want that." } else { '' }
        if ($notApplicable -and $unreadOff.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "None of the $(Format-CAInvCount $restricting.Count 'Microsoft-managed policy' 'Microsoft-managed policies') that can restrict sign-in includes an emergency account, so there is no exclusion to check." -Table $rows -Evidence $evidence -Fix 'Nothing to fix: no managed policy includes your emergency accounts.'
        }
        $facts = [ordered]@{ 'Not excluded yet' = $waitingNote; 'Report-only' = $reportNote }
        if ($noAccounts) { $facts['Not checked yet'] = 'No emergency account is configured, so whether these policies leave it out is not known. Set `CAInventory.EmergencyAccountUpn` before Microsoft switches them on.' }
        if ($unreadOff.Count -gt 0) { $facts['Not checked yet'] = (Format-CAInvUnreadNote -Reasons $unreadOff -Singular 'report-only policy' -Plural 'report-only policies').Trim() }
        $fix = 'Nothing to fix.'
        if ($waitingGaps.Count -gt 0) {
            $fix = Format-CAInvFix -Goal "exclude $(Format-CAInvFixName $waitingAccounts) from $(Format-CAInvFixName $waitingPolicies) before Microsoft switches $(if ($waitingPolicies.Count -eq 1) { 'it' } else { 'them' }) on." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.'
                'Select **Edit**, exclude the accounts, directly or through a group, and save.'
            ) -Link $link
        }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $managed.Count 'Microsoft-managed policy' 'Microsoft-managed policies'): $(if ($restricting.Count -eq 0) { 'none of them restricts sign-in, so there is nothing to exclude your emergency accounts from.' } elseif ($restrictingOn.Count -eq 0) { 'none of them is on and restricts sign-in yet.' } elseif ($waitingGaps.Count -gt 0) { 'those that are on and restrict sign-in exclude your emergency accounts.' } else { 'those that restrict sign-in, now or once switched on, exclude your emergency accounts.' })" -Table $(if ($waitingGaps.Count -gt 0) { $gapRows } else { $rows }) -Fact $facts -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-policy inventory/exclusion assessment incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Group.Read.All', 'User.Read.All', 'RoleManagement.Read.Directory') }
}
