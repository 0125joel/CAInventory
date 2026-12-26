function Test-MpCAInvIdentity07 {
    [MaesterTest(Id='MP.CA.Inv.Identity-07',Title='Dynamic groups process their membership rule',Product='entra',Feature='groups',Area='identity-lifecycle',ResourceType='Group',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $groups = @(Read-CAInvGraph -Uri 'groups?$select=id,displayName,groupTypes,membershipRule,membershipRuleProcessingState' -ApiVersion v1.0)
        # Learn: groupTypes makes a group dynamic. A group that was changed to assigned members can keep its old rule.
        $dynamic = @($groups | Where-Object { @($_.groupTypes) -contains 'DynamicMembership' })
        if ($dynamic.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No groups with a dynamic membership rule were returned.' -Evidence ([pscustomobject]@{ groupsRead = $groups.Count; first500Groups = @($groups | Select-Object -First 500) }) -Fix 'Nothing to fix: there is no dynamic group to judge.' }
        $unknown = @($dynamic | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.membershipRuleProcessingState) })
        $gaps = @($dynamic | Where-Object { $_.membershipRuleProcessingState -and $_.membershipRuleProcessingState -ne 'On' })
        $expected = 'Every dynamic group has processing set to On, and no dynamic group that a policy uses has a failed last processing.'
        # Graph returns the last processing status only on a read of one group.
        $unread = [System.Collections.Generic.List[string]]::new()
        $status = @{}
        $usedIds = @()
        try {
            $usedIds = @(@(foreach ($policy in @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)) {
                if ($policy.state -notin 'enabled', 'enabledForReportingButNotEnforced') { continue }
                Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()
                Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()
            }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $unread.Add($_.Exception.Message)
        }
        # A nested group in a used group is used too, so its own processing counts.
        if (@($usedIds).Count -gt 0) {
            try {
                $members = Read-CAInvIdentityMembership -GroupIds @($usedIds | Select-Object -Unique) -WithType
                $usedIds = @(@($usedIds) + @($members.Values | ForEach-Object { $_ } | Where-Object { $_.type -match 'group$' } | ForEach-Object { $_.id }) | Select-Object -Unique)
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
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
        $link = [ordered]@{ 'Troubleshoot dynamic membership groups' = 'https://learn.microsoft.com/en-us/entra/identity/users/groups-troubleshooting' }
        $open = 'Go to **Entra ID** > **Groups** > **All groups** and open the group.'
        if ($gaps.Count -gt 0) {
            $rows = @($gaps | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState; 'Last result' = (Get-LastResult $_) } })
            $paused = @($gaps | Where-Object { $_.membershipRuleProcessingState -ne 'On' })
            $steps = @(
                $open
                if ($paused.Count -gt 0) { "For $(Format-CAInvFixName @($paused | ForEach-Object displayName)): find out why processing was paused, then turn **Pause processing** off on the **Overview** page. That takes the role Groups Administrator." }
                if ($failedLast.Count -gt 0) { "For $(Format-CAInvFixName @($failedLast | ForEach-Object displayName)): read the error in the table, correct the rule on the **Dynamic membership rules** page and save it." }
                'Look at the members afterwards.'
            )
            $fix = Format-CAInvFix -Goal 'every dynamic group processes its rule again.' -Steps $steps -WatchOut 'A policy that uses the group follows the new membership, so people can gain or lose access.' -Link $link
            $facts = [ordered]@{}
            $unreadNote = Format-CAInvUnreadNote -Reasons $unread -Singular 'status check'
            if ($unreadNote) { $facts['Not checked'] = $unreadNote.Trim() }
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'dynamic group') $(if ($gaps.Count -eq 1) { 'is' } else { 'are' }) not processing $(if ($gaps.Count -eq 1) { 'its' } else { 'their' }) membership rule, so membership may be out of date." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $gaps -AffectedObjectType Groups -Evidence ([pscustomobject]@{ groups = $gaps; lastStatus = $status }) -Fix $fix
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Membership or processing status not read' -Summary 'Some groups or policies could not be read, so it is not known whether every dynamic group that is used is processing its rule.' -Fix (Get-CAInvReadFix -Permission 'Group.Read.All', 'Policy.Read.All')
        }
        if ($unknown.Count -gt 0) {
            $rows = @($unknown | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = 'Not reported'; 'Last result' = 'Not read' } })
            $fix = Format-CAInvFix -Goal 'get a processing state for the groups in the table.' -Steps @(
                $open
                'Check on the **Overview** page that processing is not paused.'
                'Run the test again later.'
            ) -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Processing state not returned' -Summary "$(Format-CAInvCount $unknown.Count 'dynamic group') did not report a processing state, so it is not known whether membership is up to date." -Table $rows -AffectedObjects $unknown -AffectedObjectType Groups -Evidence $unknown -Fix $fix
        }
        # Rule 3: a used group without a finished last processing is not a result.
        $usedOn = @($dynamic | Where-Object { $_.membershipRuleProcessingState -eq 'On' -and [string]$_.id -in $usedIds })
        $notFinal = @($usedOn | Where-Object { (Get-LastResult $_) -ne 'Succeeded' })
        if ($notFinal.Count -gt 0) {
            $rows = @($notFinal | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState; 'Last result' = (Get-LastResult $_) } })
            $fix = Format-CAInvFix -Goal "let $(Format-CAInvFixName @($notFinal | ForEach-Object displayName)) finish processing." -Steps @(
                'Wait and run the test again.'
                'Still not finished? Open the group under **Entra ID** > **Groups** > **All groups**, add a space at the end of the rule and save it. That starts the processing again.'
            ) -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Last processing status not final' -Summary "$(Format-CAInvCount $notFinal.Count 'dynamic group') that a policy uses $(if ($notFinal.Count -eq 1) { 'has' } else { 'have' }) no finished last processing, so membership may be out of date." -Table $rows -Evidence ([pscustomobject]@{ groups = $notFinal; lastStatus = $status }) -Fix $fix
        }
        $rows = @($dynamic | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState; 'Last result' = (Get-LastResult $_) } })
        Complete-CAInvTest -Passed $true -Summary "Processing is on for $(if ($dynamic.Count -eq 1) { 'the 1 dynamic group' } else { "all $($dynamic.Count) dynamic groups" })$(if ($usedOn.Count -eq 1) { ', and the last processing of the one that a policy uses succeeded' } elseif ($usedOn.Count -gt 1) { ", and the last processing of the $($usedOn.Count) that policies use succeeded" })." -Table $rows -Evidence ([pscustomobject]@{ groups = @($dynamic | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; membershipRuleProcessingState = $_.membershipRuleProcessingState } }); lastStatus = $status }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Dynamic-group data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Group.Read.All', 'Policy.Read.All') }
}
