function Test-MpCAInvDevice11 {
    [MaesterTest(Id='MP.CA.Inv.Device-11',Title='App protection policy coverage across the CA target audience',Product='intune',RelatedProduct='entra',Feature='app-protection',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant#require-app-protection-policy',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'DeviceManagementApps.Read.All'
    # Policies with a platform that this check does not know, so no permission helps.
    $byHand = [System.Collections.Generic.List[string]]::new()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $relevant = [System.Collections.Generic.List[object]]::new()
        $stepUp = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $policies) {
            $state = [string](Get-CAInvProperty $policy 'state' '')
            if (-not $state) { throw "Conditional Access policy '$($policy.displayName)' has no state." }
            # A state or an operator that this pack does not know does not count here; Resolve-CAInvUnknownSetting reads the policy both ways.
            if ($state -notin 'enabled', 'enabledForReportingButNotEnforced') { continue }
            $controls = @(Get-CAInvProperty $policy 'grantControls.builtInControls' @())
            if ('compliantApplication' -notin $controls) { continue }
            if (-not (Get-CAInvProperty $policy 'grantControls.operator')) { throw 'A policy requiring app protection has no grant operator.' }
            # With OR, only an approved client app may stand next to it: the migration that Learn describes. Any other control meets the grant on its own.
            if (Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantApplication') { $mode = 'enforced' }
            elseif (Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantApplication', 'approvedApplication') { $mode = 'migration' }
            else { continue }
            # First where the policy applies, then what it asks: one for only an authentication context never meets a normal sign-in.
            if ((Test-CAInvPolicyOnlyStepUp $policy) -or (Test-CAInvPolicyNoTarget $policy)) { $stepUp.Add($policy); continue }
            $relevant.Add([pscustomobject]@{ Policy=$policy; Mode=$mode; Nobody=Get-CAInvPolicyReachesNobody -Policy $policy -People; Platforms='Known' })
        }
        $stepUpNote = Get-CAInvStepUpNote $stepUp.ToArray()
        if ($relevant.Count -eq 0) {
            return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'No policy requires app protection' -Summary "No policy that is on or in report-only requires app protection$(if ($stepUpNote) { ' at sign-in' }), so there is no audience to compare." -Fact ([ordered]@{ 'Not counted' = $stepUpNote }) -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix: no policy requires app protection.'
        }

        $tenantUsers = @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,assignedLicenses,accountEnabled,externalUserState,creationType')
        if (@($tenantUsers | Where-Object { (Get-CAInvProperty $_ 'accountEnabled') -ne $false }).Count -eq 0) { throw 'The tenant user population could not be established.' }
        # App protection that cannot be read for one platform never hides a gap on the other.
        $byPlatform = @{}
        $platformError = @{}
        foreach ($name in 'iOS', 'Android') {
            try { $byPlatform[$name] = @(Get-CAInvAppProtectionTargets -CollectionUri "deviceAppManagement/$($name.ToLowerInvariant())ManagedAppProtections") }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $platformError[$name] = [string]$_.Exception.Message
            }
        }
        $findings = [System.Collections.Generic.List[object]]::new()
        $uncoveredIds = [System.Collections.Generic.List[string]]::new()
        # Policies by ID, so that two policies with one name are counted as two. Flagged: any finding; blocked or not covered: which kind.
        $flagged = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $blocked = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $notCovered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $unlicensed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $unassigned = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $allUncovered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $uncertain = [System.Collections.Generic.List[string]]::new()
        # Rows for the finding table: one per policy and platform that blocks users or cannot be decided.
        $reviewRows = [System.Collections.Generic.List[object]]::new()
        $checked = [System.Collections.Generic.List[string]]::new()
        # Policy and platform where a user is reached only through assignments with a device filter: whether it reaches the user is not decided here.
        $filterOnly = [System.Collections.Generic.List[string]]::new()
        $filterNames = [System.Collections.Generic.List[string]]::new()
        $notes = [System.Collections.Generic.List[string]]::new()
        # A policy and platform that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $partly = [System.Collections.Generic.List[string]]::new()
        $empty = 0
        foreach ($item in $relevant) {
            $policy = $item.Policy
            if ($item.Nobody -eq 'Yes') {
                $notes.Add("$($policy.displayName): applies to nobody; outside this check.")
                $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform='-'; Result='Not checked'; 'In scope'=''; 'Not covered'=''; Detail='Applies to nobody, or only to accounts of agents' })
                continue
            }
            $audience = $null
            try { $platforms = @(Get-CAInvCaMobilePlatforms -Policy $policy) }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $byHand.Add("$($policy.displayName): $($_.Exception.Message)")
                $unread.Add($byHand[-1])
                $item.Platforms = 'Unknown'
                continue
            }
            if ($platforms.Count -eq 0) {
                $item.Platforms = 'Other'
                $notes.Add("$($policy.displayName): no iOS or Android platform is in scope; outside this check.")
                $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform='-'; Result='Not checked'; 'In scope'=''; 'Not covered'=''; Detail='Targets no iOS or Android devices' })
                continue
            }
            if (-not (Get-CAInvPolicyIdentity -Policy $policy).Known) { $unread.Add("Relevant policy '$($policy.displayName)' has no user conditions."); continue }
            foreach ($platform in $platforms) {
                if ($platformError.ContainsKey($platform)) { $unread.Add($platformError[$platform]); continue }
                $protection = @($byPlatform[$platform])
                $label = "$($policy.displayName) ($platform)"
                try {
                    if (-not $audience) { $audience = Get-CAInvPolicyAudience -Policy $policy -TenantUsers $tenantUsers }
                    $coverage = Test-CAInvAppProtectionAudience -Policy $policy -Protections $protection -TenantUsers $tenantUsers -Audience $audience
                    # A filter narrows an assignment to some devices, so a user that only a filtered assignment reaches is not proven to be covered.
                    $filterOnlyUsers = @()
                    if (@($protection | Where-Object { $_.Filtered }).Count -gt 0) {
                        $plain = @($protection | Where-Object { -not $_.Filtered })
                        $filterOnlyUsers = @((Test-CAInvAppProtectionAudience -Policy $policy -Protections $plain -TenantUsers $tenantUsers -Audience $audience).Uncovered |
                                Where-Object { $_ -notin @($coverage.Uncovered) })
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                    continue
                }
                if ($coverage.MissingGroups.Count -gt 0) {
                    $notes.Add("$label references group(s) that no longer exist and contribute no members: $($coverage.MissingGroups -join ', ').")
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Note'; 'In scope'=''; 'Not covered'=''; Detail="$(Format-CAInvCount $coverage.MissingGroups.Count 'deleted group') in the policy, see Foundation-05" })
                }
                if ($coverage.Uncovered.Count -gt 0) {
                    foreach ($userId in $coverage.Uncovered) { [void]$allUncovered.Add([string]$userId) }
                    [void]$flagged.Add([string]$policy.id)
                    if ($item.Mode -eq 'migration') { [void]$notCovered.Add([string]$policy.id) } else { [void]$blocked.Add([string]$policy.id) }
                    foreach ($userId in $coverage.Unlicensed) { [void]$unlicensed.Add([string]$userId) }
                    if ($protection.Count -gt 0) { foreach ($userId in $coverage.Unassigned) { [void]$unassigned.Add([string]$userId) } }
                    $findings.Add([pscustomobject]@{
                        Policy=$policy.displayName; Platform=$platform; Result=$(if ($item.Mode -eq 'migration') { 'Not covered' } else { 'Users blocked' }); 'In scope'=$coverage.TargetCount
                        'Not covered'=$coverage.Uncovered.Count; Detail=$(if ($protection.Count -gt 0) { , @($coverage.Uncovered | Select-Object -First 10) }
                            elseif ($item.Mode -eq 'migration') { 'No app protection policy assigned; an approved client app is also accepted' }
                            else { 'No app protection policy assigned for this platform' })
                    })
                    if ($protection.Count -gt 0) { foreach ($userId in @($coverage.Uncovered | Select-Object -First 10)) { $uncoveredIds.Add([string]$userId) } }
                    if ($coverage.Unread) {
                        $partly.Add($coverage.Unread)
                        $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Note'; 'In scope'=''; 'Not covered'=''; Detail='Not every user checked' })
                    }
                }
                elseif ($coverage.GuestAmbiguousCount -gt 0) {
                    $uncertain.Add("$label has $($coverage.GuestAmbiguousCount) uncovered external user(s) whose home tenant decides whether the policy applies to them; the home tenant is not read.")
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Needs review'; 'In scope'=$coverage.TargetCount; 'Not covered'=$coverage.GuestAmbiguousCount; Detail='External users: the policy names tenants, and their home tenant is not read' })
                }
                elseif ($coverage.Nobody) {
                    $notes.Add("$label applies to no enabled user with an account in this tenant; outside this check.")
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Not checked'; 'In scope'=0; 'Not covered'=0; Detail='Applies to no enabled user in this tenant' })
                    $empty++
                }
                elseif ($filterOnlyUsers.Count -eq 0) { $checked.Add($label) }
                # Also next to users without any app protection: they stay open once those are repaired.
                $filtered = @($protection | Where-Object { $_.Filtered })
                if ($filterOnlyUsers.Count -gt 0) {
                    $filterOnly.Add($label)
                    foreach ($name in @($filtered | ForEach-Object PolicyName)) { if ($name -notin $filterNames) { $filterNames.Add($name) } }
                    # The table names the users that only a filtered assignment reaches: the first 10, as the findings show them.
                    $shownIds = @($filterOnlyUsers | Select-Object -First 10)
                    $shownNames = Resolve-CAInvName -Id $shownIds
                    $more = $filterOnlyUsers.Count - $shownIds.Count
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Needs review'; 'In scope'=$coverage.TargetCount; 'Not covered'=''; Detail="Only through an app protection policy with a device filter: $((@($shownIds | ForEach-Object { $shownNames[[string]$_] })) -join ', ')$(if ($more -gt 0) { " and $more more" })" })
                }
            }
        }
        $blockingPolicies = @($relevant | ForEach-Object { $_.Policy } | Where-Object { $flagged.Contains([string]$_.id) })
        $policyRows = @($relevant | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($_.Nobody -eq 'Yes') { 'No, applies to nobody' } elseif ($_.Platforms -eq 'Other') { 'No, not for iOS or Android' } elseif ($_.Platforms -eq 'Unknown') { 'Not known, its platform is not known' } elseif ($_.Mode -eq 'migration') { 'Yes, or an approved client app' } else { 'Yes' }) }
        })
        $rawPolicies = @(Get-CAInvPolicyEvidence (@($relevant | ForEach-Object Policy) + $stepUp))
        $appProtection = @(foreach ($name in $byPlatform.Keys) { foreach ($target in @($byPlatform[$name])) { [pscustomobject]@{ platform = $name; assigned = $target } } })
        function Get-Device11Raw { @([pscustomobject]@{ policies = $rawPolicies; appProtectionPolicies = $appProtection; findings = @($findings.ToArray()); uncertain = @($uncertain.ToArray()); notes = @($notes.ToArray()) }) }
        $facts = [ordered]@{ 'Not counted' = $stepUpNote }
        $expected = 'Every user a policy requires app protection for has an Intune license and is in the audience of an assigned iOS or Android app protection policy.'
        $link = [ordered]@{ 'Create app protection policies' = 'https://learn.microsoft.com/en-us/intune/app-management/protection/create-policy' }
        if ($findings.Count -gt 0) {
            # Show people, not object ids: users outside the app protection audience cannot satisfy the grant.
            $names = Resolve-CAInvName -Id $uncoveredIds.ToArray()
            $evidence = Get-Device11Raw
            $rows = @($findings | ForEach-Object {
                $row = $_
                if ($row.Detail -is [array]) {
                    $shown = @($row.Detail | ForEach-Object { $names[[string]$_] })
                    $more = [int]$row.'Not covered' - $shown.Count
                    $row.Detail = ($shown -join ', ') + $(if ($more -gt 0) { " and $more more" } else { '' })
                }
                $row
            }) + @($reviewRows)
            $blockedCount = $blocked.Count
            $notCoveredCount = $notCovered.Count
            $parts = [System.Collections.Generic.List[string]]::new()
            $limitNote = Get-CAInvPolicyLimitNote $blockingPolicies -Allow Platforms
            # A report-only policy stops nobody yet.
            $timing = Get-CAInvPolicyTiming @($blockingPolicies | Where-Object { $blocked.Contains([string]$_.id) })
            # Everyone can have a policy and still miss the license.
            $lack = if ($unlicensed.Count -eq 0) { 'have no app protection policy' } elseif ($unassigned.Count -eq 0 -and @($findings | Where-Object { $_.Detail -like 'No app protection policy assigned*' }).Count -eq 0) { 'have no Intune license, so app protection does not work for them' } else { 'have no app protection policy or no Intune license' }
            if ($blockedCount -gt 0) { $parts.Add("$(Format-CAInvCount $blockedCount 'policy') $(if ($timing.When -eq 'Later') { 'will block' } elseif ($blockedCount -eq 1) { 'blocks' } else { 'block' }) users on iOS or Android who $lack$(if ($limitNote) { ', where the policy applies' })$(switch ($timing.When) { 'Later' { ", $($timing.Once)" } 'Mixed' { ', or will once every policy is on' } }).") }
            if ($notCoveredCount -gt 0) { $parts.Add("$(Format-CAInvCount $notCoveredCount 'policy') $(if ($notCoveredCount -eq 1) { 'requires' } else { 'require' }) app protection or an approved client app, and users there $lack.") }
            if ($limitNote) { $facts['Applies to part of the sign-ins'] = $limitNote }
            if ($unread.Count -gt 0) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'policy and platform' -Plural 'policies and platforms').Trim() }
            if ($partly.Count -gt 0) { $facts['Partly checked'] = "For $(Format-CAInvCount $partly.Count 'policy and platform' 'policies and platforms') not every user could be checked: $($partly[0])" }
            $open = @($reviewRows | Where-Object Result -eq 'Needs review').Count
            if ($open -gt 0) { $facts['Needs review'] = "$(Format-CAInvCount $open 'more row') in the table $(if ($open -eq 1) { 'needs' } else { 'need' }) review." }
            $none = @($findings | Where-Object { $_.Detail -like 'No app protection policy assigned*' } | ForEach-Object Platform | Sort-Object -Unique)
            $blockingNames = @($blockingPolicies | ForEach-Object displayName | Select-Object -Unique)
            # Learn: the device of an external user is managed by the home tenant, so app protection usually cannot reach them.
            $guests = @($tenantUsers | Where-Object { $allUncovered.Contains([string]$_.id) -and (Get-CAInvUserGuestType -User $_) -in 'b2bCollaborationGuest', 'b2bCollaborationMember' }).Count
            $members = $allUncovered.Count - $guests
            # A member can need a license, an assignment, or both.
            $noLicense = @($tenantUsers | Where-Object { $unlicensed.Contains([string]$_.id) -and (Get-CAInvUserGuestType -User $_) -notin 'b2bCollaborationGuest', 'b2bCollaborationMember' } | ForEach-Object userPrincipalName | Sort-Object)
            $toAssign = @($tenantUsers | Where-Object { $unassigned.Contains([string]$_.id) -and (Get-CAInvUserGuestType -User $_) -notin 'b2bCollaborationGuest', 'b2bCollaborationMember' }).Count -gt 0
            if ($noLicense.Count -gt 0) { $facts['Without an Intune license'] = "$(Format-CAInvCount $noLicense.Count 'user'): $(@($noLicense | Select-Object -First 5) -join ', ')$(if ($noLicense.Count -gt 5) { " and $($noLicense.Count - 5) more" }). App protection does not work for them." }
            # Learn: since 2026-06-30 a policy with Require approved client app can only be turned off or deleted.
            $readOnly = @($blockingPolicies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @()) -contains 'approvedApplication' } | ForEach-Object displayName | Select-Object -Unique)
            $editable = @($blockingNames | Where-Object { $_ -notin $readOnly })
            $readOnlyNote = if ($readOnly.Count -gt 0) { "$(Format-CAInvFixName $readOnly) $(if ($readOnly.Count -eq 1) { 'asks' } else { 'ask' }) for **Require approved client app** and can only be turned off or deleted since June 30, 2026. To leave $(if ($members -eq 0) { 'guests' } else { 'someone' }) out, make a new policy with the same settings and controls, but with **Require app protection policy** in place of **Require approved client app** and with that exclusion. Then turn the old one off.$(if ($guests -gt 0) { ' Check first that another policy requires MFA for guests (`MP.CA.Inv.Identity-21`).' })" }
            $steps = @(
                if ($noLicense.Count -gt 0) { 'Give the users under **Without an Intune license** a license with Microsoft Intune, and check that Intune is selected in it: Microsoft 365 admin center, **Users** > **Active users** > **Licenses and apps**.' }
                if ($members -gt 0 -and ($toAssign -or $none.Count -gt 0)) {
                    'In the Microsoft Intune admin center, go to **Apps** > **Protection**.'
                    if ($none.Count -gt 0) { "Create a policy for $($none -join ' and '), choose the apps and assign it to the users of $(Format-CAInvFixName $blockingNames)." }
                    if ($toAssign) {
                        "Open the policy for the platform in the table. Under **Assignments**, include the missing users, for example the same groups as $(Format-CAInvFixName $blockingNames)."
                        'Check the excluded groups: someone in an excluded group does not get the policy.'
                    }
                }
                if ($guests -gt 0 -and $editable.Count -gt 0) { "For guests: an external user usually cannot meet this requirement. In $(Format-CAInvFixName $editable), under **Users** > **Exclude**, select **Guest or external users**. After this, guests no longer need app protection. Check first that another policy requires MFA for them (``MP.CA.Inv.Identity-21``)." }
                if ($members -gt 0 -and $editable.Count -gt 0) { "Should they not need app protection? Then exclude them from $(Format-CAInvFixName $editable) instead." }
                if ($editable.Count -eq 0) { $readOnlyNote }
            )
            $goal = if ($members -gt 0) { "give every user in the table an app protection policy$(if ($noLicense.Count -gt 0) { ' and an Intune license' })." } else { "keep external users out of $(Format-CAInvFixName $blockingNames)." }
            $watch = @(
                if ($blockedCount -gt 0) { 'These users are blocked, or will be once the Conditional Access policy is on.' }
                if ($editable.Count -gt 0) { $readOnlyNote }
            )
            $fix = Format-CAInvFix -Goal $goal -Steps $steps -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary ($parts -join ' ') -PolicyTable $policyRows -Table $rows -Fact $facts -Expected $expected -AffectedObjects $blockingPolicies -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($uncertain.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'decide whether the external users in the table need app protection.' -Steps @(
                'Compare the home tenants of the guests with the list of external tenants in the Conditional Access policy.'
                'Does the policy not apply to them? Then there is nothing to fix.'
                'Does it apply? Include them in an app protection policy, or exclude guests of all external organizations from the Conditional Access policy.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "App protection coverage could not be decided for $(Format-CAInvCount @($reviewRows | Where-Object Result -eq 'Needs review').Count 'policy and platform' 'policies and platforms'); the table says why." -PolicyTable $policyRows -Table @($reviewRows) -Fact $facts -Expected $expected -Evidence (Get-Device11Raw) -Fix $fix
        }
        if ($filterOnly.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'decide whether the filtered app protection policies cover the users in the table.' -Steps @(
                "Open $(Format-CAInvFixName $filterNames.ToArray()) in the Microsoft Intune admin center, under **Apps** > **Protection**, and read the **Assignments** and their filter."
                'Does the filter leave out the device of a user? Then that user needs another app protection policy.'
                'Does the filter include the device? Then the user is covered and nothing needs to change.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "For $(Format-CAInvCount $filterOnly.Count 'policy and platform' 'policies and platforms') some users are reached only by app protection with a device filter, so it is not decided whether they get it. The table names them." -PolicyTable $policyRows -Table @($reviewRows) -Fact $facts -Expected $expected -Evidence (Get-Device11Raw) -Fix $fix
        }
        if ($checked.Count -eq 0) {
            if ($empty -gt 0 -or @($relevant | Where-Object Nobody -eq 'Yes').Count -gt 0) {
                return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'No policy in scope applies to anybody' -Summary 'No policy that requires app protection on iOS or Android applies to an enabled user with an account in this tenant, so there is no audience to compare.' -PolicyTable $policyRows -Table @($reviewRows) -Fact $facts -Evidence (Get-Device11Raw) -Fix 'Nothing to fix: no policy applies to a user.'
            }
            return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'No iOS or Android policy in scope.' -Summary "Policies requiring app protection$(if ($stepUpNote) { ' at sign-in' }) only target platforms other than iOS and Android; this check does not assess Windows app protection." -PolicyTable $policyRows -Table @($reviewRows) -Fact $facts -Evidence (Get-Device11Raw) -Fix 'Nothing to fix: no policy targets iOS or Android.'
        }
        Complete-CAInvTest -Passed $true -Summary 'Every user that a policy requires app protection for on iOS or Android has an assigned app protection policy.' -PolicyTable $policyRows -Table @(@($checked | ForEach-Object { [pscustomobject]@{ Covered = $_ } })) -Fact $facts -Evidence (Get-Device11Raw) -Fix 'Nothing to fix.'
    }
    catch {
        $message = $_.Exception.Message
        $fix = if ($message -in $byHand) { Format-CAInvFix -Goal 'judge by hand what the check cannot.' -Steps @("Check which platforms this policy applies to: $message") } else { Get-CAInvReadFix -Permission $permission }
        Complete-CAInvTest -Investigate -Summary "App protection audience coverage could not be completely assessed: $message" -Fix $fix
    }
}
