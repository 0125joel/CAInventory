function Test-MpCAInvFoundation09 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-09',Title='Baseline MFA policy for all users',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre=('T1078.004','T1110'),Control=('cis-m365:5.2.2.2','cisa-scuba:MS.AAD.3.2'),Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # Which users a policy targets does not matter: the baseline holds when every enabled user ends up covered.
        $link = [ordered]@{ 'Require MFA for all users' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength' }
        $mfaPolicies = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyRequiresMfa -Policy $_) })
        # The Microsoft template "Require MFA for all users" targets All resources with no other condition, so a
        # policy that narrows the resources or the sign-ins it applies to is not the baseline.
        # A browser policy and an apps policy count together, per client app, through the slices (E09). Legacy clients only never count.
        $legacyIds = @($policies | Where-Object {
                $types = @(Get-CAInvProperty $_ 'conditions.clientAppTypes' @() | Where-Object { $_ })
                $types.Count -gt 0 -and 'all' -notin $types -and 'browser' -notin $types -and 'mobileAppsAndDesktopClients' -notin $types
            } | ForEach-Object { [string]$_.id })
        $allScoped = @(foreach ($policy in $mfaPolicies) {
            # An application filter in include mode narrows the resources; in exclude mode it acts as excluded apps.
            $filterMode = [string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.mode' '')
            $reasons = @(
                if (@(Get-CAInvProperty $policy 'conditions.applications.includeApplications' @()) -notcontains 'All') { 'does not target All resources' }
                if ($filterMode -eq 'include') { 'application filter' }
                if ([string]$policy.id -in $legacyIds) { 'legacy clients only' }
                Get-CAInvPolicyNarrowing -Policy $policy -Allow ClientApps | ForEach-Object Label
            )
            [pscustomobject]@{
                Policy = $policy
                Reasons = $reasons
                SkipsApps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()).Count -gt 0 -or (Test-CAInvPolicyFiltersAppsOut $policy)
                Requires = if (Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '') { 'Authentication strength' } else { 'MFA' }
            }
        })
        $notBaseline = @($allScoped | Where-Object { $_.Reasons.Count })
        $baseline = @($allScoped | Where-Object { -not $_.Reasons.Count } | ForEach-Object Policy)
        $skipsApps = @($allScoped | Where-Object SkipsApps | ForEach-Object Policy)
        $expected = 'Every enabled user, except emergency and Directory Synchronization accounts, falls under a policy that is on, targets All resources without conditions and requires MFA or an authentication strength.'
        if ($baseline.Count -eq 0) {
            $rows = @($notBaseline | Sort-Object { $_.Policy.displayName } | ForEach-Object {
                $conditions = @($_.Reasons | Where-Object { $_ -ne 'does not target All resources' })
                $text = @($(if ($_.Reasons -contains 'does not target All resources') { 'Does not target All resources' }), $(if ($conditions.Count) { "Narrowed by $($conditions -join ', ')" }) | Where-Object { $_ }) -join '; '
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $_.Policy).Policy; Requires = $_.Requires; 'Why not baseline' = $text }
            })
            $summary = if ($notBaseline.Count) { "$(Format-CAInvCount $notBaseline.Count 'MFA policy' 'MFA policies') $(if ($notBaseline.Count -eq 1) { 'is' } else { 'are' }) on, but none covers All resources on every sign-in, so there is no MFA baseline." }
                else { 'No policy that is on requires MFA, so there is no MFA baseline.' }
            $narrowedForAll = @($notBaseline | Where-Object { $_.Reasons -notcontains 'does not target All resources' -and @(Get-CAInvProperty $_.Policy 'conditions.users.includeUsers' @()) -contains 'All' } | ForEach-Object { [string]$_.Policy.displayName })
            # Which policy would be the baseline once it is on; only shown in the fix.
            $ready = @()
            try {
                $ready = @($policies | Where-Object {
                        -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyRequiresMfa -Policy $_) -and
                        @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
                        @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @()) -contains 'All' -and
                        @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @() | Where-Object { $_ }).Count -eq 0 -and
                        -not (Get-CAInvProperty $_ 'conditions.applications.applicationFilter' $null) -and
                        @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0
                    } | ForEach-Object { [string]$_.displayName })
            }
            catch { Write-CAInvTrace "ready policies not determined error=$($_.Exception.Message)" }
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that requires MFA for all users on All resources.' -Settings ([ordered]@{
                    'Users' = 'Include **All users**; exclude your emergency accounts and the role **Directory Synchronization Accounts**'
                    'Target resources' = '**All resources**, without exclusions'
                    'Conditions' = 'None'
                    'Grant' = '**Require multifactor authentication** or an authentication strength'
                }) -Narrowed $narrowedForAll -Ready $ready -WatchOut 'Exclude your emergency accounts before you switch the policy on.' -Link $link
            $facts = [ordered]@{
                'Policies' = if ($rows.Count -eq 0) { 'No policy that is on requires MFA.' }
                'Authentication strength' = Get-CAInvWeakStrengthNote -Policies @($policies | Where-Object { Test-CAInvPolicyEnabled $_ })
            }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects @($notBaseline | ForEach-Object Policy) -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix $fix
        }
        $complete = @($baseline | Where-Object { $_ -notin $skipsApps })
        if ($complete.Count -eq 0) {
            # Keywords Conditional Access accepts in place of an appId; only a GUID goes to the appId filter.
            $keywords = @{ Office365 = 'Office 365'; MicrosoftAdminPortals = 'Microsoft Admin Portals' }
            $spCache = @{}
            $rows = @(foreach ($policy in ($baseline | Sort-Object displayName)) {
                $policyName = (Get-CAInvPolicyRow -Policy $policy).Policy
                foreach ($appId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @())) {
                    $appKey = [string]$appId
                    if (-not $spCache.ContainsKey($appKey)) {
                        $spCache[$appKey] = if ($keywords.ContainsKey($appKey)) { @($keywords[$appKey]) }
                            elseif ($appKey -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
                                # Only the name comes from this read; without it the result shows the appId.
                                try { @(@(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$appKey'&`$select=id,appId,displayName" -ApiVersion v1.0).displayName) }
                                catch { if (-not (Test-CAInvReadError $_)) { throw }; Write-Verbose "Application name lookup for $appKey failed: $($_.Exception.Message)"; @() }
                            }
                            else { @($appKey) }
                    }
                    $name = @($spCache[$appKey]) -join ', '
                    [pscustomobject]@{ Policy = $policyName; 'Excluded application' = $(if ($name) { $name } else { "Not found in this tenant ($appKey)" }) }
                }
                if (Test-CAInvPolicyFiltersAppsOut $policy) {
                    [pscustomobject]@{ Policy = $policyName; 'Excluded application' = "Apps that match the filter: $([string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.rule' ''))" }
                }
            })
            $names = @($baseline | ForEach-Object displayName | Sort-Object)
            $fix = Format-CAInvFix -Goal 'have one MFA policy for All resources without excluded applications.' -Steps @(
                "Go to **Entra ID** > **Conditional Access** > **Policies** and open $(Format-CAInvFixName $names). Leave it **On** and do not change it yet."
                'Create a second policy with the same settings, without the excluded applications or application filter that the table names. Leave it in **Report-only**.'
                'Check its **Policy impact**.'
                'Then set the new policy to **On**, or remove the same exclusions under **Target resources** in the live policy and delete the copy.'
            ) -WatchOut 'Sign-ins to the excluded apps start to need MFA. Check first that those apps and their users can meet it.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$($baseline.Count) $(if ($baseline.Count -eq 1) { 'policy that is on requires' } else { 'policies that are on require' }) MFA on All resources, but every one excludes applications." -Table $rows -Expected 'At least one baseline MFA policy has no application exclusions (Microsoft Learn: a baseline MFA policy targeting all users and all resources without any app exclusions; CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.2).' -AffectedObjects $baseline -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $baseline) -Fix $fix
        }
        # A policy that excludes applications or narrows the sign-ins does not count; it is named for an uncovered user.
        $narrowed = @($allScoped | Where-Object { $_.Policy -notin $complete -and $_.Reasons -notcontains 'does not target All resources' } | ForEach-Object Policy)
        # Whoever a policy blocks on every resource at every sign-in needs no MFA: a block wins from every other policy (Microsoft Learn).
        $blocking = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyBlocks $_) -and [string]$_.id -notin $legacyIds -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps).Count -eq 0 -and
                @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @()) -contains 'All' -and
                @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @() | Where-Object { $_ }).Count -eq 0 -and
                -not (Get-CAInvProperty $_ 'conditions.applications.applicationFilter' $null)
            })
        # A policy for one client app type is counted through the slices, with the policy for the other type; a block wins as before.
        $counting = @(@($complete) + @($blocking))
        $missing = @()
        $slices = @(Get-CAInvPolicySlice -Policies $counting -ClientApp -Missing ([ref]$missing))
        # A slice without a policy is open for everyone in it, so the slices count only when there is none.
        $coverage = Get-CAInvUserCoverage -Policies @($counting | Where-Object { Test-CAInvPolicyModernClients $_ }) -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Slices $(if ($missing.Count -eq 0) { $slices } else { @() })
        if ($coverage.Verdict -ne 'Passed') {
            $policyRows = @($allScoped | Sort-Object { $_.Policy.displayName } | ForEach-Object {
                $row = Get-CAInvPolicyRow -Policy $_.Policy
                $counted = if ($_.Policy -in $complete) { if (Test-CAInvPolicyModernClients $_.Policy) { 'Yes' } else { if ('browser' -in @(Get-CAInvProperty $_.Policy 'conditions.clientAppTypes' @())) { 'Yes, for browsers' } else { 'Yes, for mobile apps and desktop clients' } } } elseif ($_.Reasons.Count) { "No, $(@($_.Reasons) -join ', ')" } else { 'No, excludes applications' }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $counted }
            }) + @($blocking | Sort-Object displayName | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = 'Yes, it blocks' } })
            # The client apps without any policy, as the portal names them.
            $openApps = if ($missing -contains 'apps') { 'Mobile apps and desktop clients' } else { 'Browser' }
            $doneApps = if ($missing -contains 'apps') { 'browsers' } else { 'mobile apps and desktop clients' }
            $lead = 'The MFA baseline does not reach every user.'
            $more = @{}
            if ($missing.Count -gt 0) {
                # The policies that are there must cover every user alone (A1). Otherwise the normal conclusion and a new policy for all client apps.
                $half = Get-CAInvUserCoverage -Policies $counting -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
                # A policy that is on and requires MFA, but that only an excluded app keeps away from the open client apps (A5).
                $missingType = if ($missing -contains 'apps') { 'mobileAppsAndDesktopClients' } else { 'browser' }
                $excludedOnly = @($allScoped | Where-Object {
                        $types = @(Get-CAInvProperty $_.Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
                        $_.SkipsApps -and -not $_.Reasons.Count -and ($missingType -in $types -or 'all' -in $types)
                    })
                if ($half.Verdict -eq 'Passed' -and $excludedOnly.Count -eq 0) { $lead = "The MFA baseline is only for $doneApps." }
                if ($half.Verdict -eq 'Passed') {
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'also require MFA for the other client apps.' -Settings ([ordered]@{
                                    'Users' = 'Include **All users**; exclude your emergency accounts and the role **Directory Synchronization Accounts**'
                                    'Target resources' = '**All resources**, without exclusions'
                                    'Client apps' = "**$openApps**"
                                    'Grant' = '**Require multifactor authentication** or an authentication strength'
                                }) -WatchOut 'Exclude your emergency accounts before you switch the policy on.' -Link $link) }
                }
                else {
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'create a policy that requires MFA for all users on All resources.' -Settings ([ordered]@{
                                    'Users' = 'Include **All users**; exclude your emergency accounts and the role **Directory Synchronization Accounts**'
                                    'Target resources' = '**All resources**, without exclusions'
                                    'Conditions' = 'None'
                                    'Grant' = '**Require multifactor authentication** or an authentication strength'
                                }) -WatchOut 'Exclude your emergency accounts before you switch the policy on.' -Link $link) }
                }
            }
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead $lead -Expected $expected -AffectedObjects $counting -PolicyTable $policyRows -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory' -Link $link @more
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($allScoped | Where-Object { $_.Policy -in $complete } | Sort-Object { $_.Policy.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Requires = $_.Requires }
        }) + @($blocking | Sort-Object displayName | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Requires = 'Block' } }) }
        $facts = [ordered]@{ 'Coverage' = ([string]$coverage.Note).Trim() }
        Complete-CAInvTest -Passed $true -Summary "Every user has to use MFA on All resources, through $($complete.Count) $(if ($complete.Count -eq 1) { 'policy that is on' } else { 'policies that are on' })$(if ($blocking.Count -gt 0) { ', or is blocked' })." -Table $rows -Fact $facts -AffectedObjects $complete -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $complete); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
    }
    catch {
        Complete-CAInvTest -Investigate -Summary "Could not read baseline MFA policy data: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All')
    }
}
