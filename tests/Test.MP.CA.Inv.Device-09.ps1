function Test-MpCAInvDevice09 {
    [MaesterTest(Id='MP.CA.Inv.Device-09',Title='App protection policy as a CA dependency',Product='intune',RelatedProduct='entra',Feature='app-protection',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'Policy.Read.All', 'DeviceManagementApps.Read.All', 'RoleManagement.Read.Directory'
    $unread = $null
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $nobody = @{}
        $reach = @{}
        $stepUp = [System.Collections.Generic.List[object]]::new()
        $otherPlatform = [System.Collections.Generic.List[object]]::new()
        # A policy that could not be judged never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $mam = @(foreach ($policy in $policies) {
            if ($policy.state -notin 'enabled', 'enabledForReportingButNotEnforced' -or -not (Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantApplication')) { continue }
            # First where the policy applies, then what it asks: one for only an authentication context never meets a normal sign-in.
            if ((Test-CAInvPolicyOnlyStepUp $policy) -or (Test-CAInvPolicyNoTarget $policy)) { $stepUp.Add($policy); continue }
            # A policy that applies to nobody blocks nobody.
            if (($nobody[[string]$policy.id] = Get-CAInvPolicyReachesNobody -Policy $policy -People) -eq 'Yes') { continue }
            try { $platforms = @(Get-CAInvCaMobilePlatforms -Policy $policy) }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add("$($policy.displayName): $($_.Exception.Message)")
                continue
            }
            # One for only other platforms than iOS and Android needs other app protection than this check reads.
            if ($platforms.Count -eq 0) { $otherPlatform.Add($policy); continue }
            $reach[[string]$policy.id] = $platforms
            $policy
        })
        $facts = [ordered]@{ 'Not counted' = Get-CAInvStepUpNote $stepUp.ToArray() }
        if ($unread.Count -gt 0) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'policy' -Plural 'policies').Trim() }
        $ios = @(Read-CAInvGraph 'deviceAppManagement/iosManagedAppProtections')
        $android = @(Read-CAInvGraph 'deviceAppManagement/androidManagedAppProtections')
        $protections = @($ios) + @($android)
        $rows = @(
            @($ios | ForEach-Object { [pscustomobject]@{ 'App protection policy' = [string]$_.displayName; Platform = 'iOS'; Assigned = $(if ($null -eq (Get-CAInvProperty $_ 'isAssigned')) { 'Not known' } else { Get-CAInvProperty $_ 'isAssigned' }); 'Deployed apps' = $(if ($null -eq (Get-CAInvProperty $_ 'deployedAppCount')) { 'Not known' } else { Get-CAInvProperty $_ 'deployedAppCount' }) } })
            @($android | ForEach-Object { [pscustomobject]@{ 'App protection policy' = [string]$_.displayName; Platform = 'Android'; Assigned = $(if ($null -eq (Get-CAInvProperty $_ 'isAssigned')) { 'Not known' } else { Get-CAInvProperty $_ 'isAssigned' }); 'Deployed apps' = $(if ($null -eq (Get-CAInvProperty $_ 'deployedAppCount')) { 'Not known' } else { Get-CAInvProperty $_ 'deployedAppCount' }) } })
        )
        $evidence = @($protections | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; isAssigned = Get-CAInvProperty $_ 'isAssigned'; deployedAppCount = Get-CAInvProperty $_ 'deployedAppCount' } })
        $mamAffected = @($mam | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        $otherRows = @($otherPlatform | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = 'No, not for iOS or Android' } })
        $policyRows = @($mam | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = 'Yes, requires app protection' } }) + $otherRows
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence (@($mam) + $stepUp + $otherPlatform)); appProtectionPolicies = @($evidence) })
        if ($protections.Count -eq 0 -and $mam.Count -eq 0) {
            if ($unread.Count -gt 0) { throw $unread[0] }
            return Complete-CAInvTest -Passed $true -Summary 'No app protection policy exists and no Conditional Access policy that is on or in report-only and applies to anybody requires one for iOS or Android at sign-in.' -PolicyTable $policyRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: no policy requires app protection for iOS or Android at sign-in.'
        }
        $link = [ordered]@{ 'Create app protection policies' = 'https://learn.microsoft.com/en-us/intune/app-management/protection/create-policy' }
        $assigned = @($protections | Where-Object { (Get-CAInvProperty $_ 'isAssigned') -eq $true })
        $unassigned = @($protections | Where-Object { (Get-CAInvProperty $_ 'isAssigned') -eq $false })
        $unknownAssignment = @($protections | Where-Object { $null -eq (Get-CAInvProperty $_ 'isAssigned') })
        # Only a count that was returned and is 0 proves an empty policy.
        $empty = @($assigned | Where-Object { $null -ne (Get-CAInvProperty $_ 'deployedAppCount' $null) -and [int](Get-CAInvProperty $_ 'deployedAppCount' 0) -le 0 })
        $filled = @($assigned | Where-Object { $_ -notin $empty })
        # An app protection policy is for one platform, so each platform that a policy covers needs its own.
        $bare = @(foreach ($set in @(@{ Name = 'iOS'; Policies = $ios }, @{ Name = 'Android'; Policies = $android })) {
            if (@($mam | Where-Object { $set.Name -in $reach[[string]$_.id] }).Count -gt 0 -and @($set.Policies | Where-Object { $_ -in $filled -or $_ -in $unknownAssignment }).Count -eq 0) { $set.Name }
        })
        $stopped = @($mam | Where-Object { $nobody[[string]$_.id] -eq 'No' -and @($reach[[string]$_.id] | Where-Object { $_ -in $bare }).Count -gt 0 })
        if ($bare.Count -gt 0) {
            $mam = $stopped
            if ($mam.Count -eq 0) { throw 'It is not known whether the policy applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.' }
            $mamAffected = @($mam | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
            $policyRows = @($mam | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = 'Yes, requires app protection' } }) + $otherRows
            # A report-only policy of the target set counts as On, but stops nobody yet.
            $timing = Get-CAInvPolicyTiming $mam
            $on = $timing.When -ne 'Later'
            $effect = switch ($timing.When) { 'Now' { 'are blocked' } 'Mixed' { 'are blocked, or will be once every policy is on' } default { "will be blocked $($timing.Once)" } }
            # Only the platforms where nobody gets app protection need a repair.
            $bare = @($bare | Where-Object { $_ -in @($mam | ForEach-Object { $reach[[string]$_.id] }) })
            if ('iOS' -notin $bare) { $ios = @() }
            if ('Android' -notin $bare) { $android = @() }
            $protections = @($ios) + @($android)
            $assigned = @($assigned | Where-Object { $_ -in $protections })
            $where = if ($bare.Count -eq 1) { " for $($bare[0])" } else { '' }
            $limitNote = Get-CAInvPolicyLimitNote $mam -Allow Platforms
            if ($limitNote) { $effect = $effect -replace 'blocked', 'blocked where the policy applies' }
            $summary = "$(Format-CAInvCount $mam.Count 'policy' 'policies') $(if ($mam.Count -eq 1) { 'requires' } else { 'require' }) app protection, but $(if ($assigned.Count -eq 0) { "no app protection policy is assigned$where" } else { "no assigned app protection policy$where has deployed apps" }), so users$(if ($bare.Count -eq 1) { ' there' }) cannot meet the grant and $effect."
            if ($limitNote) { $facts['Applies to part of the sign-ins'] = $limitNote }
            if ($protections.Count -eq 0) { $facts['App protection policies'] = "None exists for $($bare -join ' or ')." }
            # Only what is missing: apps, an assignment or both.
            $withApps = @($protections | Where-Object { $null -ne (Get-CAInvProperty $_ 'deployedAppCount' $null) -and [int](Get-CAInvProperty $_ 'deployedAppCount' 0) -gt 0 })
            $onlyAssign = $assigned.Count -eq 0 -and $withApps.Count -gt 0
            $onlyApps = $assigned.Count -gt 0
            $change = if ($onlyAssign) { $withApps } elseif ($onlyApps) { $assigned } else { $protections }
            $missing = @(if ('iOS' -in $bare -and $ios.Count -eq 0) { 'iOS/iPadOS' }; if ('Android' -in $bare -and $android.Count -eq 0) { 'Android' })
            $steps = @(
                'In the Microsoft Intune admin center, go to **Apps** > **Protection**.'
                if ($protections.Count -eq 0) { "Create a policy for $($missing -join ' and one for ')." } else { "Open $(Format-CAInvFixName @($change | ForEach-Object { [string]$_.displayName }))." }
                if (-not $onlyAssign) { 'Under **Apps**, choose the apps, for example **Core Microsoft Apps**.' }
                if (-not $onlyApps) { "Under **Assignments**, include the users of $(Format-CAInvFixName @($mam | ForEach-Object displayName))." }
                # A platform whose policies are all left out of the steps above still blocks its users.
                foreach ($set in @(@{ Policies = $ios }, @{ Policies = $android })) {
                    if ($set.Policies.Count -eq 0 -or @($set.Policies | Where-Object { $_ -in $change }).Count -gt 0) { continue }
                    $ready = @($set.Policies | Where-Object { $_ -in $withApps })
                    if ($ready.Count -gt 0) { "Assign $(Format-CAInvFixName @($ready | ForEach-Object { [string]$_.displayName })) to the same users." }
                    else { "In $(Format-CAInvFixName @($set.Policies | ForEach-Object { [string]$_.displayName })), choose the apps too and assign it to the same users." }
                }
                if ($protections.Count -gt 0 -and $missing.Count -gt 0) { "Also create a policy for $($missing -join ' and '), with apps and an assignment to the same users." }
            )
            $watch = if ($on) { 'Users are blocked until this is done. If that is a problem now, set the Conditional Access policy to **Report-only** for the moment.' } else { 'Do this before the Conditional Access policy is set to **On**.' }
            $fix = Format-CAInvFix -Goal 'assign an app protection policy with apps to the users who need it.' -Steps $steps -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $rows -Fact $facts -Expected 'Each platform, iOS or Android, where a policy requires app protection has an app protection policy that is assigned and has apps.' -AffectedObjects $mamAffected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        # No policy that is on and applies to anybody requires app protection: nothing to judge, even with an app protection policy.
        if ($mam.Count -eq 0 -and $unread.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No policy that is on or in report-only and applies to anybody requires app protection for iOS or Android, so there is nothing to judge.' -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: no policy requires app protection at sign-in.' }
        function Get-Device09ReadFix { param($what) Format-CAInvFix -Goal "let the check read $what of every app protection policy." -Steps @(
            'In the Microsoft Intune admin center, go to **Apps** > **Protection** and check the **Assignments** and **Apps** of the policies marked **Not known**.'
            'Run the test again.'
        ) }
        if ($unknownAssignment.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'At least one app protection policy does not report whether it is assigned, so the check cannot tell if users are covered.' -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $raw -Fix (Get-Device09ReadFix 'the assignment')
        }
        $unknownApps = @($assigned | Where-Object { $null -eq (Get-CAInvProperty $_ 'deployedAppCount' $null) })
        if ($unknownApps.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "$(Format-CAInvCount $unknownApps.Count 'assigned app protection policy' 'assigned app protection policies') $(if ($unknownApps.Count -eq 1) { 'does' } else { 'do' }) not report how many apps it is deployed to, so the check cannot tell if it protects anything." -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $raw -Fix (Get-Device09ReadFix 'the deployed apps')
        }
        # The platforms are fine for the policies that could be judged. One that could not may ask for a platform that has none.
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($unassigned.Count -gt 0 -or $empty.Count -gt 0) {
            $problem = [System.Collections.Generic.List[string]]::new()
            if ($assigned.Count -gt $empty.Count) { $problem.Add("$(Format-CAInvCount ($assigned.Count - $empty.Count) 'app protection policy is' 'app protection policies are') assigned with apps deployed") }
            if ($unassigned.Count -gt 0) { $problem.Add("$(Format-CAInvCount $unassigned.Count 'app protection policy is' 'app protection policies are') not assigned") }
            if ($empty.Count -gt 0) { $problem.Add("$(Format-CAInvCount $empty.Count 'assigned policy has' 'assigned policies have') no deployed apps") }
            $facts['Protects nobody'] = 'A policy that is not assigned, or has no apps, protects nobody.'
            return Complete-CAInvTest -Passed $true -Summary "$($problem -join '; ')." -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $assigned.Count 'app protection policy' 'app protection policies') $(if ($assigned.Count -eq 1) { 'is' } else { 'are' }) assigned and $(if ($assigned.Count -eq 1) { 'has' } else { 'have' }) apps deployed." -PolicyTable $policyRows -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch {
        $message = $_.Exception.Message
        # A platform that this check does not know: no permission helps.
        $fix = if ($unread -and $message -in $unread) { Format-CAInvFix -Goal 'judge by hand what the check cannot.' -Steps @("Check which platforms this policy applies to: $message") } else { Get-CAInvReadFix -Permission $permission }
        Complete-CAInvTest -Investigate -Summary "App protection dependencies could not be completely assessed: $message" -Fix $fix
    }
}
