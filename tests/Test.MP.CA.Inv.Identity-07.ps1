function Test-MpCAInvIdentity07 {
    [MaesterTest(Id='MP.CA.Inv.Identity-07',Title='Dynamic groups process their membership rule',Product='entra',Feature='groups',Area='identity-lifecycle',ResourceType='Group',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $groups = @(Read-CAInvGraph -Uri 'groups?$select=id,displayName,membershipRule,membershipRuleProcessingState' -ApiVersion v1.0)
        $dynamic = @($groups | Where-Object { $_.membershipRule })
        if ($dynamic.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No groups with a dynamic membership rule were returned.' }
        $unknown = @($dynamic | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.membershipRuleProcessingState) })
        $gaps = @($dynamic | Where-Object { $_.membershipRuleProcessingState -and $_.membershipRuleProcessingState -ne 'On' })
        $expected = 'Every dynamic group has membership processing set to On, and the last processing of every dynamic group that a Conditional Access policy uses did not fail. Resume processing, correct the rule, or replace the group.'
        # Graph returns the last processing status only on a read of one group.
        $unread = [System.Collections.Generic.List[string]]::new()
        $status = @{}
        $usedIds = @()
        try {
            $usedIds = @(@(foreach ($policy in @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)) {
                if ($policy.state -eq 'disabled') { continue }
                Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()
                Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()
            }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $unread.Add($_.Exception.Message)
        }
        foreach ($group in @($dynamic | Where-Object { $_.membershipRuleProcessingState -eq 'On' -and [string]$_.id -in $usedIds })) {
            try {
                $one = @(Read-CAInvGraph -Uri "groups/$($group.id)`?`$select=id,membershipRuleProcessingStatus" -ApiVersion beta)
                $status[[string]$group.id] = Get-CAInvProperty -InputObject $one[0] -Path 'membershipRuleProcessingStatus' -Default $null
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        }
        function Get-LastResult($Group) {
            if (-not $status.ContainsKey([string]$Group.id)) { return 'Not read' }
            $last = $status[[string]$Group.id]
            $text = [string](Get-CAInvProperty -InputObject $last -Path 'status' -Default '')
            if (-not $text) { return 'Not reported' }
            $message = [string](Get-CAInvProperty -InputObject $last -Path 'errorMessage' -Default '')
            if ($text -eq 'Failed' -and $message) { return "Failed: $message" }
            $text
        }
        $failedLast = @($dynamic | Where-Object { $_.membershipRuleProcessingState -eq 'On' -and $status.ContainsKey([string]$_.id) -and [string](Get-CAInvProperty -InputObject $status[[string]$_.id] -Path 'status' -Default '') -eq 'Failed' })
        $gaps = @($gaps + $failedLast)
        if ($gaps.Count -gt 0) {
            $rows = @($gaps | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState; 'Last result' = (Get-LastResult $_) } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'dynamic group') $(if ($gaps.Count -eq 1) { 'is' } else { 'are' }) not processing $(if ($gaps.Count -eq 1) { 'its' } else { 'their' }) membership rule, so membership may be out of date.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'status check')" -Table $rows -Expected $expected -AffectedObjects $gaps -AffectedObjectType Groups -Evidence $gaps
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($unknown.Count -gt 0) {
            $rows = @($unknown | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = 'Not reported'; 'Last result' = 'Not read' } })
            return Complete-CAInvTest -Skipped -SkipReason 'Processing state not returned' -Summary "$(Format-CAInvCount $unknown.Count 'dynamic group') did not report a processing state, so it is not known whether membership is up to date." -Table $rows -AffectedObjects $unknown -AffectedObjectType Groups -Evidence $unknown
        }
        # Rule 3: a used group without a finished last processing is not a result.
        $usedOn = @($dynamic | Where-Object { $_.membershipRuleProcessingState -eq 'On' -and [string]$_.id -in $usedIds })
        $notFinal = @($usedOn | Where-Object { (Get-LastResult $_) -ne 'Succeeded' })
        if ($notFinal.Count -gt 0) {
            $rows = @($notFinal | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState; 'Last result' = (Get-LastResult $_) } })
            return Complete-CAInvTest -Skipped -SkipReason 'Last processing status not final' -Summary "$(Format-CAInvCount $notFinal.Count 'dynamic group') that a policy uses $(if ($notFinal.Count -eq 1) { 'has' } else { 'have' }) no finished last processing (Succeeded or Failed), so it is not known whether the membership is up to date." -Table $rows
        }
        $rows = @($dynamic | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState; 'Last result' = (Get-LastResult $_) } })
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $dynamic.Count 'dynamic group') $(if ($dynamic.Count -eq 1) { 'is' } else { 'are' }) processing $(if ($dynamic.Count -eq 1) { 'its' } else { 'their' }) membership rule." -Table $rows -Evidence @($dynamic | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; membershipRuleProcessingState = $_.membershipRuleProcessingState } })
    }
    catch { Complete-CAInvTest -Investigate -Summary "Dynamic-group data unavailable: $($_.Exception.Message)" }
}
