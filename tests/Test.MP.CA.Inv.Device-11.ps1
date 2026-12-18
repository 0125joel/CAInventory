function Test-MpCAInvDevice11 {
    [MaesterTest(Id='MP.CA.Inv.Device-11',Title='App protection policy coverage across the CA target audience',Product='intune',RelatedProduct='entra',Feature='app-protection',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant#require-app-protection-policy',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $relevant = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $policies) {
            $state = [string](Get-CAInvProperty $policy 'state' '')
            if ($state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) {
                throw "Conditional Access policy '$($policy.displayName)' has unknown state '$state'."
            }
            if ($state -eq 'disabled') { continue }
            $controls = @(Get-CAInvProperty $policy 'grantControls.builtInControls' @())
            if ('compliantApplication' -notin $controls) { continue }
            $operator = [string](Get-CAInvProperty $policy 'grantControls.operator' '')
            if ($operator -notin @('AND', 'OR')) { throw 'A policy requiring app protection has an unknown grant operator.' }
            $strength = [bool](Get-CAInvProperty $policy 'grantControls.authenticationStrength.id' '')
            $count = $controls.Count + [int]$strength
            if ($operator -eq 'OR' -and $count -gt 1) {
                $alternatives = @($controls | Where-Object { $_ -ne 'compliantApplication' })
                $migration = -not $strength -and $alternatives.Count -gt 0 -and
                    @($alternatives | Where-Object { $_ -ne 'approvedApplication' }).Count -eq 0
                if (-not $migration) { continue }
                $mode = 'migration'
            }
            else { $mode = 'enforced' }
            if (-not (Get-CAInvProperty $policy 'conditions.users')) {
                throw "Relevant policy '$($policy.displayName)' has no user conditions."
            }
            $relevant.Add([pscustomobject]@{ Policy=$policy; Mode=$mode })
        }
        if ($relevant.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No policy that is on or in report-only requires app protection, so there is no audience to cover.'
        }

        $tenantUsers = @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,assignedLicenses,accountEnabled')
        if (@($tenantUsers | Where-Object { (Get-CAInvProperty $_ 'accountEnabled') -ne $false }).Count -eq 0) { throw 'The tenant user population could not be established.' }
        $ios = @(Get-CAInvAppProtectionTargets -CollectionUri 'deviceAppManagement/iosManagedAppProtections')
        $android = @(Get-CAInvAppProtectionTargets -CollectionUri 'deviceAppManagement/androidManagedAppProtections')
        $byPlatform = @{ iOS=$ios; Android=$android }
        $findings = [System.Collections.Generic.List[object]]::new()
        $uncoveredIds = [System.Collections.Generic.List[string]]::new()
        $uncertain = [System.Collections.Generic.List[string]]::new()
        # Rows for the finding table: one per policy and platform that blocks users or cannot be decided.
        $reviewRows = [System.Collections.Generic.List[object]]::new()
        $checked = [System.Collections.Generic.List[string]]::new()
        # Migration: the policy still accepts an approved client app, so a user without app protection is not blocked.
        $notBlocked = [System.Collections.Generic.List[string]]::new()
        $notes = [System.Collections.Generic.List[string]]::new()
        # A policy and platform that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $relevant) {
            $policy = $item.Policy
            try { $platforms = @(Get-CAInvCaMobilePlatforms -Policy $policy) }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
                continue
            }
            if ($platforms.Count -eq 0) {
                $notes.Add("$($policy.displayName): no iOS or Android platform is in scope; outside this check.")
                $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform='-'; Result='Not checked'; 'In scope'=''; 'Not covered'=''; Detail='The policy targets no iOS or Android devices, so this check does not apply.' })
                continue
            }
            foreach ($platform in $platforms) {
                $protection = @($byPlatform[$platform])
                $label = "$($policy.displayName) ($platform)"
                if ($protection.Count -eq 0) {
                    if ($item.Mode -eq 'migration') {
                        $notBlocked.Add("$label has no assigned app protection policy while approvedApplication remains an alternative.")
                        $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Not blocked'; 'In scope'=''; 'Not covered'=''; Detail="No app protection policy is assigned, but the policy still accepts an approved client app instead, so users are not blocked yet." })
                    }
                    else { $findings.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Users blocked'; 'In scope'='all'; 'Not covered'='all'; Detail='No app protection policy is assigned for this platform.' }) }
                    continue
                }
                try { $coverage = Test-CAInvAppProtectionAudience -Policy $policy -Protections $protection -TenantUsers $tenantUsers }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                    continue
                }
                if ($coverage.MissingGroups.Count -gt 0) {
                    $notes.Add("$label references group(s) that no longer exist and contribute no members: $($coverage.MissingGroups -join ', ').")
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Note'; 'In scope'=''; 'Not covered'=''; Detail="$(Format-CAInvCount $coverage.MissingGroups.Count 'group') in the policy no longer $(if ($coverage.MissingGroups.Count -eq 1) { 'exists' } else { 'exist' }) and $(if ($coverage.MissingGroups.Count -eq 1) { 'adds' } else { 'add' }) nobody (see Foundation-05)." })
                }
                # In migration mode an approved client app is still an alternative, so nobody is blocked yet, whatever the guest exclusion removes.
                $notCovered = $coverage.Uncovered.Count + $coverage.GuestAmbiguousCount
                if ($item.Mode -eq 'migration' -and $notCovered -gt 0) {
                    $notBlocked.Add("$label has uncovered users; approvedApplication is an alternative, so they are not blocked.")
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Not blocked'; 'In scope'=$coverage.TargetCount; 'Not covered'=$notCovered; Detail='These users are not blocked yet, because the policy still accepts an approved client app instead.' })
                }
                elseif ($coverage.Uncovered.Count -gt 0) {
                    $findings.Add([pscustomobject]@{
                        Policy=$policy.displayName; Platform=$platform; Result='Users blocked'; 'In scope'=$coverage.TargetCount
                        'Not covered'=$coverage.Uncovered.Count; Detail=@($coverage.Uncovered | Select-Object -First 10)
                    })
                    foreach ($userId in @($coverage.Uncovered | Select-Object -First 10)) { $uncoveredIds.Add([string]$userId) }
                }
                elseif ($coverage.GuestAmbiguousCount -gt 0) {
                    $uncertain.Add("$label has $($coverage.GuestAmbiguousCount) uncovered user(s) that the guest/external-user exclusion may remove; userType alone cannot decide that.")
                    $reviewRows.Add([pscustomobject]@{ Policy=$policy.displayName; Platform=$platform; Result='Needs review'; 'In scope'=$coverage.TargetCount; 'Not covered'=$coverage.GuestAmbiguousCount; Detail='These users may be guests that the policy excludes; the user type alone cannot tell.' })
                }
                else { $checked.Add($label) }
            }
        }
        $blockingPolicies = @($relevant | ForEach-Object { $_.Policy } | Where-Object { $_.displayName -in @($findings | ForEach-Object { $_.Policy }) })
        if ($findings.Count -gt 0) {
            # Show people, not object ids: users outside the app protection audience cannot satisfy the grant.
            $names = Resolve-CAInvName -Id $uncoveredIds.ToArray()
            $rows = @($findings | ForEach-Object {
                $row = $_
                if ($row.Detail -is [array]) {
                    $shown = @($row.Detail | ForEach-Object { $names[[string]$_] })
                    $more = [int]$row.'Not covered' - $shown.Count
                    $row.Detail = ($shown -join ', ') + $(if ($more -gt 0) { " and $more more" } else { '' })
                }
                $row
            }) + @($reviewRows)
            $policyCount = @($findings | ForEach-Object { $_.Policy } | Select-Object -Unique).Count
            $summary = "$(Format-CAInvCount $policyCount 'policy') $(if ($policyCount -eq 1) { 'blocks' } else { 'block' }) users on iOS or Android who are outside every assigned app protection policy, because they cannot meet the 'require app protection' grant.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'policy and platform' -Plural 'policies and platforms')"
            $open = @($reviewRows | Where-Object Result -eq 'Needs review').Count
            if ($open -gt 0) { $summary += " $(Format-CAInvCount $open 'more row') in the table $(if ($open -eq 1) { 'needs' } else { 'need' }) review." }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every user a policy requires app protection for is in the audience of an assigned iOS or Android app protection policy.' -AffectedObjects $blockingPolicies -AffectedObjectType ConditionalAccess -Evidence @($findings.ToArray() + $uncertain.ToArray() + $notes.ToArray())
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($uncertain.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "App protection coverage could not be decided for $(Format-CAInvCount @($reviewRows | Where-Object Result -eq 'Needs review').Count 'policy and platform' 'policies and platforms'); the table says why." -Table @($reviewRows) -Expected 'Every user a policy requires app protection for is in the audience of an assigned iOS or Android app protection policy.' -Evidence @($uncertain.ToArray() + $notes.ToArray())
        }
        if ($notBlocked.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "No user is blocked by a policy that requires app protection. For $(Format-CAInvCount $notBlocked.Count 'policy and platform' 'policies and platforms') that is only because the policy still accepts an approved client app; assign an app protection policy before you remove that control." -Table @($reviewRows) -Evidence @($notBlocked.ToArray() + $checked.ToArray() + $notes.ToArray())
        }
        if ($checked.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No iOS or Android policy in scope.' -Summary 'Policies requiring app protection only target platforms other than iOS and Android; this check does not assess Windows app protection.' -Evidence $notes.ToArray()
        }
        Complete-CAInvTest -Passed $true -Summary "Every user that a policy requires app protection for on iOS or Android is in the audience of an assigned app protection policy." -Table @(@($checked | ForEach-Object { [pscustomobject]@{ Covered = $_ } })) -Evidence @($checked.ToArray() + $notes.ToArray())
    }
    catch { Complete-CAInvTest -Investigate -Summary "App protection audience coverage could not be completely assessed: $($_.Exception.Message)" }
}
