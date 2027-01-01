function Test-MpCAInvCondition07 {
    [MaesterTest(Id='MP.CA.Inv.Condition-07',Title='Device code flow blocked',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1528',Control='cis-m365:5.2.2.12',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # transferMethods is a flags enum: Graph returns one string such as 'deviceCodeFlow,authenticationTransfer'.
        function Get-TransferMethod($Policy) {
            @(@(Get-CAInvProperty $Policy 'conditions.authenticationFlows.transferMethods' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
        }
        function Get-FlowRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            [pscustomobject]@{
                Policy    = $row.Policy
                State     = $row.State
                Counted   = if ($Policy -in $qualifying) { 'Yes' } elseif ($Policy -in $sliced) { "Yes, for $(if ('browser' -in @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" } elseif (-not (Test-CAInvPolicyEnabled $Policy)) { "No, $($row.State.ToLowerInvariant())" } elseif ($Policy -in $narrowed) { 'No, only part of the sign-ins' } else { 'No' }
                Users     = if (@(Get-CAInvProperty $Policy 'conditions.users.includeUsers' @()) -contains 'All') { 'All users' } else { 'Selected users' }
                Resources = if (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application 'All') { 'All resources' } else { 'Selected resources' }
                Action    = if (Test-CAInvPolicyBlocks $Policy) { 'Blocks' } else { 'Does not block' }
            }
        }
        $deviceCode = @($policies | Where-Object { (Get-TransferMethod $_) -contains 'deviceCodeFlow' })
        # Which users a policy targets does not matter: every enabled user must end up blocked.
        $blocking = @($deviceCode | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyBlocks $_) -and (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        # A browser policy and an apps policy count together, per client app, through the slices, as Device-12 does.
        # A policy for legacy clients only is in neither list, so it never counts.
        $clientMap = ConvertTo-CAInvClientAppMap -Policies $blocking
        $browserOrApps = @($clientMap.browser + $clientMap.apps)
        # Authentication flows are the point of this check; any other condition limits the policy to part of the
        # sign-ins, so such a policy does not count.
        $qualifying = @($blocking | Where-Object { (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0 })
        $sliced = @($blocking | Where-Object { -not (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and $_ -in $browserOrApps -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows, ClientApps).Count -eq 0 })
        $narrowed = @($blocking | Where-Object { $_ -in $browserOrApps -and $_ -notin $qualifying -and $_ -notin $sliced })
        $pool = @($qualifying) + @($sliced)
        $missing = @()
        $slices = @(Get-CAInvPolicySlice -Policies $pool -ClientApp -Missing ([ref]$missing))
        $expected = 'Every enabled user, except emergency and Directory Synchronization Accounts, is covered by a policy that is on and blocks device code flow on all resources at every sign-in.'
        $policyRows = @($deviceCode | Sort-Object displayName | ForEach-Object { Get-FlowRow $_ })
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $(if ($deviceCode.Count -gt 0) { $deviceCode } else { $policies })) })
        $link = [ordered]@{ 'Block authentication flows' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows' }
        $first = 'Look in the sign-in logs who uses device code flow now: filter on authentication protocol **Device code**.'
        $deviceNote = 'A tool or meeting room device that needs device code flow stops working. Exclude only its account; this check then names it.'
        $settings = [ordered]@{
            'Users, include'                  = 'All users'
            'Users, exclude'                  = 'Emergency accounts'
            'Target resources'                = 'All resources; exclude Device Registration Service'
            'Conditions, authentication flows' = 'Device code flow'
            'Other conditions'                = 'None'
            'Grant'                           = 'Block access'
        }
        $createGoal = 'create a policy that blocks device code flow for all users.'
        if ($pool.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow AuthenticationFlows -Singular 'blocks device code flow on all resources' -Plural 'block device code flow on all resources'
            $fix = Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -First $first -WatchOut $deviceNote -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        if ($pool.Count -eq 0) {
            $enabled = @($deviceCode | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($deviceCode | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $targetVerb = if ($deviceCode.Count -eq 1) { 'targets' } else { 'target' }
            $status = if ($deviceCode.Count -eq 0) { 'No policy targets it, so users can still be phished with a device code.' }
            elseif ($enabled.Count -eq 0) { "$(Format-CAInvCount $deviceCode.Count 'policy' 'policies') $targetVerb it, but none is on ($($reportOnly.Count) in report-only, the rest off)." }
            else { "$(Format-CAInvCount $enabled.Count 'policy that is on' 'policies that are on') $targetVerb it, but none blocks it on all resources." }
            $ready = @($deviceCode | Where-Object {
                    -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and (Test-CAInvPolicyBlocks $_) -and
                    (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All') -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0
                } | ForEach-Object displayName)
            $facts = [ordered]@{}
            if ($deviceCode.Count -eq 0) { $facts['Policies'] = 'None targets device code flow.' }
            $fix = if ($ready.Count -eq 0 -and $enabled.Count -gt 0) {
                # A policy that is on is not widened to a block for everyone: that would hit everybody at once.
                Format-CAInvFix -Goal $createGoal -Steps @(
                    $first
                    "Leave $(Format-CAInvFixName @($enabled | ForEach-Object displayName)) as $(if ($enabled.Count -eq 1) { 'it is: it does' } else { 'they are: they do' }) not block device code flow on all resources."
                    'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                    'Leave the new policy in **Report-only** and use **Policy impact** to see whose sign-ins it would change.'
                    'Set the new policy to **On**.'
                ) -Settings $settings -WatchOut $deviceNote -Link $link
            }
            else { Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -Ready $ready -First $first -WatchOut $deviceNote -Link $link }
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked for all users on all resources. $status" -Table $policyRows -Fact $facts -Expected $expected -AffectedObjects $deviceCode -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        # A slice without a policy is open for everyone in it, so the slices count only when there is none.
        # Whoever a policy blocks at every sign-in is covered too. Such a policy is never one to add users to.
        $full = @(Get-CAInvFullBlockPolicy -Policies $policies)
        $policyRows += @($full | ForEach-Object { $row = Get-FlowRow $_; $row.Counted = 'Yes, blocks every sign-in'; $row })
        $coverage = Get-CAInvUserCoverage -Policies @($qualifying + $full) -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow AuthenticationFlows -Slices $(if ($missing.Count -eq 0) { $slices } else { @() })
        if ($coverage.Verdict -ne 'Passed') {
            $lead = 'Device code flow is not blocked for every user.'
            $more = @{}
            if ($missing.Count -gt 0) {
                # The client apps without any policy, as the portal names them.
                $openApps = if ($missing -contains 'apps') { 'Mobile apps and desktop clients' } else { 'Browser' }
                $doneApps = if ($missing -contains 'apps') { 'browsers' } else { 'mobile apps and desktop clients' }
                # The policies that are there must block device code flow for every user alone (A1). Otherwise the normal conclusion and a new policy.
                $half = Get-CAInvUserCoverage -Policies @($pool + $full) -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow AuthenticationFlows
                if ($half.Verdict -eq 'Passed') {
                    $lead = "Device code flow is blocked only for $doneApps."
                    $settings['Conditions, client apps'] = "**$openApps**"
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'also block device code flow for the other client apps.' -Settings $settings -WatchOut $deviceNote -Link $link) }
                }
                else {
                    # A new policy for all client apps, without a client-app condition.
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -WatchOut $deviceNote -Link $link) }
                }
            }
            return Complete-CAInvUserCoverage -Block -Coverage $coverage -Lead $lead -Expected $expected -AffectedObjects $pool -PolicyTable $policyRows -EvidencePolicy @($deviceCode + $full) -Goal 'bring the users in the table under a policy that already blocks device code flow.' -WatchOut $deviceNote -Link $link -Permission $permission @more
        }
        # Authentication transfer is checked by MP.CA.Inv.Condition-13.
        $facts = [ordered]@{}
        if ($coverage.Note) { $facts['Coverage'] = $coverage.Note.Trim() }
        $deviceRegistration = '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9'
        $excludedText = [string](Get-CAInvExcludedApplicationNote -Policies $pool -IgnoreApplication $deviceRegistration)
        # A policy that excludes other apps is not 'all resources'. When the policies without such an exclusion already cover every user,
        # the conclusion stays 'all resources' and no excluded-applications fact is shown (A4).
        if ($excludedText.Trim()) {
            function Test-WithoutExclusion($Policy) { @(Get-CAInvProperty $Policy 'conditions.applications.excludeApplications' @() | Where-Object { $_ -and $_ -ne $deviceRegistration }).Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $Policy) }
            $plainQualifying = @($qualifying | Where-Object { Test-WithoutExclusion $_ })
            $plainPool = @($plainQualifying) + @($sliced | Where-Object { Test-WithoutExclusion $_ })
            $plainMissing = @()
            $plainSlices = @(Get-CAInvPolicySlice -Policies $plainPool -ClientApp -Missing ([ref]$plainMissing))
            $plainCoverage = Get-CAInvUserCoverage -Policies @($plainQualifying + $full) -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow AuthenticationFlows -Slices $(if ($plainMissing.Count -eq 0) { $plainSlices } else { @() })
            if ($plainCoverage.Verdict -eq 'Passed') { $excludedText = '' }
        }
        if ($excludedText.Trim()) { $facts['Excluded applications'] = $excludedText.Trim() }
        # A policy that excludes an app does not block device code flow there: the conclusion says so (E29).
        $scope = if ($excludedText.Trim()) { 'all resources except the excluded applications' } else { 'all resources' }
        $allEvidence = @([pscustomobject]@{ policies = @(@($evidence[0].policies) + @(Get-CAInvPolicyEvidence $full)); users = @($coverage.Evidence) })
        Complete-CAInvTest -Passed $true -Summary "Device code flow is blocked for every user on $scope, through $(Format-CAInvCount $pool.Count 'policy' 'policies')." -PolicyTable $policyRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Evidence $allEvidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
