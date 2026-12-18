function Test-MpCAInvFoundation10 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-10',Title='Microsoft-managed CA policies',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $managed = @(foreach ($policy in $policies) {
            $origin = $null
            if ($policy.displayName -like 'Microsoft-managed:*') { $origin = 'Microsoft-managed prefix (indicator, not Graph-confirmed origin)' }
            elseif ($policy.displayName -in @('Require phishing resistant authentication for admins','Block legacy authentication')) {
                $origin = 'Baseline security mode name match (low-confidence; customer policies can share the name)'
            }
            if ($origin) { [pscustomobject]@{ Policy=$policy; Origin=$origin } }
        })
        if ($managed.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No policy is named like a Microsoft-managed policy or a Baseline security mode policy.'
        }
        $restricting = @(foreach ($entry in $managed) {
            $policy = $entry.Policy
            # Microsoft switches its own report-only policies on by itself, so the exclusion must be there before that.
            $switchesOn = $policy.state -eq 'enabledForReportingButNotEnforced' -and $policy.displayName -like 'Microsoft-managed:*'
            if ($policy.state -ne 'enabled' -and -not $switchesOn) { continue }
            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
            if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
            $policy
        })
        $accounts = if ($restricting.Count -gt 0) { @(Read-CAInvEmergencyAccount) } else { @() }
        $excludedBy = @{}
        foreach ($policy in $restricting) { $excludedBy[[string]$policy.id] = Get-CAInvPolicyExcludedId -Policy $policy }
        # A policy that does not include the account (agents, guests, workload identities, another group) can never block it.
        $unread = [System.Collections.Generic.List[string]]::new()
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
                    if ($excludedIds.Unread) { throw $excludedIds.Unread }
                    [pscustomobject]@{
                        User=$account.userPrincipalName; Policy=$policy.displayName
                        State=$policy.state
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                }
            }
        })
        $notApplicable = ($accounts.Count -gt 0 -and @($accounts | Where-Object { @($scope[$_.id]).Count -gt 0 }).Count -eq 0)
        $evidence = @([pscustomobject]@{ Inventory=$managed; EmergencyExposure=$exposure })
        $definite = @($exposure)
        $enabledGaps = @($definite | Where-Object { $_.State -eq 'enabled' })
        $waitingGaps = @($definite | Where-Object { $_.State -ne 'enabled' })
        $waitingPolicies = @($waitingGaps | ForEach-Object { $_.Policy } | Select-Object -Unique)
        $waitingAccounts = @($waitingGaps | ForEach-Object { $_.User } | Select-Object -Unique)
        $waitingNote = if ($waitingGaps.Count -gt 0) { "$(Format-CAInvCount $waitingAccounts.Count 'emergency account') $(if ($waitingAccounts.Count -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $waitingPolicies.Count 'Microsoft-managed policy' 'Microsoft-managed policies') that $(if ($waitingPolicies.Count -eq 1) { 'is' } else { 'are' }) still in report-only; exclude $(if ($waitingAccounts.Count -eq 1) { 'it' } else { 'them' }) before Microsoft switches $(if ($waitingPolicies.Count -eq 1) { 'it' } else { 'them' }) on." } else { '' }
        $gapRows = @($definite | Sort-Object Policy, User | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.User; Policy = $_.Policy; Problem = $(if ($_.State -eq 'enabled') { 'Not excluded' } else { 'Not excluded; report-only now, but Microsoft can switch it on' }) } })
        if ($enabledGaps.Count -gt 0) {
            $policyNames = @($enabledGaps | ForEach-Object { $_.Policy } | Select-Object -Unique)
            $affected = @($restricting | Where-Object { $_.displayName -in $policyNames })
            $accountCount = @($enabledGaps | ForEach-Object { $_.User } | Select-Object -Unique).Count
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $accountCount 'emergency account') $(if ($accountCount -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $policyNames.Count 'policy' 'policies') that $(if ($policyNames.Count -eq 1) { 'is' } else { 'are' }) on, so a sign-in restriction can lock them out.$(if ($waitingNote) { " $waitingNote" })$(Format-CAInvUnreadNote -Reasons $unread -Singular 'policy check')" -Table $gapRows -Expected 'Every emergency account is excluded, directly, through a role or through a group, from each enabled Microsoft-managed policy.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $reportOnly = @($managed | Where-Object { $_.Policy.state -eq 'enabledForReportingButNotEnforced' })
        $noAccounts = ($restricting.Count -gt 0 -and $accounts.Count -eq 0)
        $rows = @($managed | Sort-Object { $_.Policy.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            $review = @(
                if ($_.Policy.state -eq 'enabledForReportingButNotEnforced' -and $_.Policy.displayName -like 'Microsoft-managed:*') { 'Report-only: a Microsoft-managed policy can switch on by itself after 30 days' }
                if ($noAccounts -and $_.Policy.state -ne 'disabled') { 'No emergency account configured to check' }
            ) -join '; '
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Recognized = if ($_.Origin -like 'Microsoft-managed*') { 'Microsoft-managed name' } else { 'Baseline security mode name' }; Review = $review }
        })
        $affected = @($managed | ForEach-Object { $_.Policy })
        if ($noAccounts) {
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$(Format-CAInvCount $restricting.Count 'policy' 'policies') named like Microsoft-managed or Baseline security mode $(if ($restricting.Count -eq 1) { 'restricts' } else { 'restrict' }) sign-in or can be switched on by Microsoft, but no emergency account is configured, so the exclusions could not be checked. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." -Table $rows
        }
        $waiting = @($reportOnly | Where-Object { $_.Policy.displayName -like 'Microsoft-managed:*' }).Count
        $reportNote = if ($waiting -gt 0) { " $waiting $(if ($waiting -eq 1) { 'is' } else { 'are' }) still in report-only and can be switched on by Microsoft; set $(if ($waiting -eq 1) { 'it' } else { 'them' }) to Off if you do not want that." } else { '' }
        if ($notApplicable) {
            return Complete-CAInvTest -Skipped -SkipReason 'No managed policy includes the emergency accounts' -Summary "None of the $(Format-CAInvCount $restricting.Count 'policy' 'policies') named like Microsoft-managed or Baseline security mode that $(if ($restricting.Count -eq 1) { 'restricts' } else { 'restrict' }) sign-in includes an emergency account (they target other users or groups, guests, or agent or workload identities), so there is no exclusion to check." -Table $rows
        }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $managed.Count 'policy' 'policies') $(if ($managed.Count -eq 1) { 'is' } else { 'are' }) named like Microsoft-managed or Baseline security mode, $(if ($waitingGaps.Count -gt 0) { 'and the ones that are on and restrict sign-in for your emergency accounts exclude them.' } else { 'and the ones that restrict sign-in for your emergency accounts, now or once Microsoft switches them on, exclude them.' })$(if ($waitingNote) { " $waitingNote" })$reportNote" -Table $(if ($waitingGaps.Count -gt 0) { $gapRows } else { $rows }) -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-policy inventory/exclusion assessment incomplete: $($_.Exception.Message)" }
}
