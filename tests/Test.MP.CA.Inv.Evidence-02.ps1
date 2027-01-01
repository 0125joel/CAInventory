function Test-MpCAInvEvidence02 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-02',Title='No sign-ins without Conditional Access',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ServicePrincipal',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-conditional-access-gap-analyzer',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $history = Read-CAInvSignInHistory
        $signins = @($history.Rows)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'No interactive sign-ins were returned; coverage cannot be assessed.' -Fact (Add-CAInvNotReadFact -History $history) -Evidence ([pscustomobject]@{ SignIns = $signins }) -Fix (Format-CAInvFix -Goal 'get interactive sign-ins to assess.' -Steps @('Check that the tenant has Entra ID P1 and that `CAInventory.LookbackDays` is right.', 'Run the test again.')) }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # Coverage is read per policy result in each sign-in, not from conditionalAccessStatus: Learn says that status
        # can show success when no policy applied. A result value this check does not know is named in the result.
        $unknownValues = [System.Collections.Generic.SortedSet[string]]::new()
        # Conditional Access protects sign-ins to cloud resources, not the Windows sign-in itself (Microsoft Learn,
        # monitoring-health/reports-faq), so no policy can close this one.
        $windowsSignInApp = '38aa3b87-a06d-4817-b275-7a316988d93b'
        $windowsSignIns = 0
        # An older sign-in from a log that does not hold the policies says nothing about coverage: left out and named.
        $signins = @($signins | Where-Object { -not (Get-CAInvProperty $_ 'CAInvNoPolicy' $false) })
        # Graph leaves the policies out of every row, so older rows from another source say nothing about that.
        $anyEvaluated = @($(if ($history.Recent.Count -gt 0) { $history.Recent } else { $signins }) | Where-Object {
            @(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()).Count -gt 0
        }).Count -gt 0
        if ($signins.Count -gt 0 -and -not $anyEvaluated -and @($policies | Where-Object { $_.state -eq 'enabled' }).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'Policies are on, but no sign-in shows an evaluated policy, so coverage could not be measured.' -Fact (Add-CAInvNotReadFact -History $history -Policy -Fact ([ordered]@{ Cause = 'Graph leaves the policies out when the account that reads the logs may not read Conditional Access.' })) -Evidence ([pscustomobject]@{ Policies = @(Get-CAInvPolicyEvidence $policies); SignIns = (Measure-CAInvSignIn $signins) }) -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'AuditLog.Read.All')
        }

        # Covered: at least one policy result is success or failure (the policy applied). NotCovered: no policy applied
        # (notApplied, notEnabled, notAppliedAllAppsExclusion or report-only results only, or none evaluated). Unknown:
        # any other value, for example unknown, unknownFutureValue or notEnoughInformation, which is not a final outcome.
        # Graph's what's new (October 2026) marks policies skipped by an all-apps exclusion with notAppliedAllAppsExclusion.
        function Get-Evidence02Class([object[]]$Evaluated) {
            $results = @($Evaluated | ForEach-Object { [string](Get-CAInvProperty $_ 'result' '') })
            if (@($results | Where-Object { $_ -in @('success', 'failure') }).Count -gt 0) { return 'Covered' }
            # Not covered by that policy: conditions not met, policy off, skipped by an all-apps exclusion, or report-only.
            $notCovering = @('notApplied', 'notEnabled', 'notAppliedAllAppsExclusion')
            $open = @($results | Where-Object { $_ -notin $notCovering -and $_ -notlike 'reportOnly*' })
            if ($open.Count -gt 0) { return 'Unknown' }
            'NotCovered'
        }

        $coveredCount = 0
        $failedSkipped = 0
        $emergencySignIns = 0
        $open = [System.Collections.Generic.List[object]]::new()
        # Many sign-ins have the same policy results, so equal results are judged once.
        $classes = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        foreach ($signin in $signins) {
            $weight = Measure-CAInvSignIn $signin
            $evaluated = @(Get-CAInvProperty $signin 'appliedConditionalAccessPolicies' @())
            $policyKey = @(foreach ($policy in $evaluated) { "$($policy.displayName)`t$($policy.result)" }) -join "`n"
            $class = $null
            if (-not $classes.TryGetValue($policyKey, [ref]$class)) {
                $class = if ($evaluated.Count -eq 0) { 'NotCovered' } else { Get-Evidence02Class $evaluated }
                $classes[$policyKey] = $class
            }
            if ($class -eq 'Covered') { $coveredCount += $weight; continue }
            # A sign-in that failed gave no access. One that fails before the user is known (for example a wrong
            # answer to a remote sign-in challenge) never reaches Conditional Access, so it is not a coverage gap.
            if ([int](Get-CAInvProperty $signin 'status.errorCode' 0) -ne 0) { $failedSkipped += $weight; continue }
            $appId = [string](Get-CAInvProperty $signin 'appId' '')
            $category = if ($appId -eq $windowsSignInApp) { 'Windows sign-in' } else { 'Counted' }
            if ($category -eq 'Windows sign-in') { $windowsSignIns += $weight }
            $open.Add([pscustomobject]@{ SignIn = $signin; Weight = $weight; Class = $class; Category = $category; Evaluated = $evaluated; PolicyKey = $policyKey })
        }

        # Without the emergency account list, an uncovered sign-in may be a break-glass account: read it only then.
        # A read error here propagates to the outer catch.
        $emergencyIds = @()
        if (@($open | Where-Object { $_.Category -eq 'Counted' -and $_.Class -eq 'NotCovered' }).Count -gt 0) {
            $emergencyIds = @(Read-CAInvEmergencyAccount | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') } | Where-Object { $_ })
        }
        foreach ($item in @($open | Where-Object { $_.Category -eq 'Counted' })) {
            $userId = [string](Get-CAInvProperty $item.SignIn 'userId' '')
            if ($userId -and $userId -in $emergencyIds) { $item.Category = 'Emergency account'; $emergencySignIns += $item.Weight }
        }

        # One row per application and category. The app is the appId, else the display name.
        $groups = @{}
        $seenPolicies = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($item in $open) {
            $name = [string](Get-CAInvProperty $item.SignIn 'appDisplayName' '')
            $appId = [string](Get-CAInvProperty $item.SignIn 'appId' '')
            $key = if ($appId) { $appId } elseif ($name) { $name } else { '(unknown)' }
            $groupKey = "$key|$($item.Category)"
            if (-not $groups.ContainsKey($groupKey)) {
                $groups[$groupKey] = [pscustomobject]@{ App = $key; AppName = $name; Category = $item.Category; SignIns = 0; NotCovered = 0; LastSeen = $null
                    Users = [System.Collections.Generic.SortedSet[string]]::new(); Results = [System.Collections.Generic.SortedSet[string]]::new()
                    Causes = [System.Collections.Generic.SortedSet[string]]::new() }
            }
            $group = $groups[$groupKey]
            $group.SignIns += $item.Weight
            $seen = ConvertTo-CAInvUtcDate (Get-CAInvProperty $item.SignIn 'createdDateTime')
            if ($seen -and ($null -eq $group.LastSeen -or $seen -gt $group.LastSeen)) { $group.LastSeen = $seen }
            $firstSeen = $seenPolicies.Add("$groupKey`n$($item.PolicyKey)")
            if ($item.Class -eq 'NotCovered') {
                $group.NotCovered += $item.Weight
                if ($firstSeen) { foreach ($cause in @(Get-CAInvEvidenceGapCause -Evaluated $item.Evaluated)) { [void]$group.Causes.Add($cause) } }
            }
            if ($item.Category -eq 'Counted' -and $item.Class -eq 'Unknown') {
                foreach ($value in @($item.Evaluated | ForEach-Object { [string](Get-CAInvProperty $_ 'result' '') } | Where-Object { $_ -notin @('notApplied', 'notEnabled', 'notAppliedAllAppsExclusion') -and $_ -notlike 'reportOnly*' })) {
                    [void]$unknownValues.Add($(if ($value) { $value } else { '(no result)' }))
                }
            }
            $upn = [string](Get-CAInvProperty $item.SignIn 'userPrincipalName' '')
            if ($upn) { [void]$group.Users.Add($upn) }
            if (-not $firstSeen) { continue }
            foreach ($policy in $item.Evaluated) {
                [void]$group.Results.Add("$([string](Get-CAInvProperty $policy 'displayName' '')): $([string](Get-CAInvProperty $policy 'result' ''))")
            }
        }
        $all = @($groups.Values | Sort-Object SignIns -Descending)
        # A sign-in can arrive without appDisplayName; look the app up so the table shows a name, not an app id.
        foreach ($group in @($all | Where-Object { -not $_.AppName } | Select-Object -First 20)) {
            if ($group.App -notmatch '^[0-9a-fA-F-]{36}$') { continue }
            try {
                $sp = @(Read-CAInvGraph -Uri 'servicePrincipals' -QueryParameters @{ '$filter' = "appId eq '$($group.App)'"; '$select' = 'displayName' })[0]
                $group.AppName = [string](Get-CAInvProperty $sp 'displayName' '')
            }
            catch { Write-Verbose "App name lookup for $($group.App) failed: $($_.Exception.Message)" }
            if (-not $group.AppName) { $group.AppName = "Unknown app ($($group.App))" }
        }
        $rows = @($all | ForEach-Object {
            $users = @($_.Users)
            $results = @($_.Results)
            [pscustomobject]@{
                App = if ($_.AppName) { $_.AppName } else { $_.App }
                'Sign-ins' = $_.SignIns
                'Last seen' = if ($_.LastSeen) { $_.LastSeen.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '' }
                Users = if ($users.Count -gt 5) { "$($users[0..4] -join ', ') and $($users.Count - 5) more" } else { $users -join ', ' }
                Why = if ($_.Category -ne 'Counted') { '' } elseif ($_.NotCovered -gt 0) { @($_.Causes) -join ', ' } else { 'Result not final' }
                'Policy results' = if ($results.Count -eq 0) { 'No policy was evaluated' } elseif ($results.Count -gt 5) { "$(($results[0..4]) -join '; ') and $($results.Count - 5) more" } else { $results -join '; ' }
                Counted = switch ($_.Category) { 'Counted' { 'Yes' } 'Emergency account' { 'No, emergency account' } 'Windows sign-in' { 'No, Windows sign-in' } }
            }
        })
        $rows = @($rows | Sort-Object { if ($_.Counted -eq 'Yes') { 0 } else { 1 } }, { - [int]$_.'Sign-ins' })

        # The oldest sign-in in the log, for the Passed summary.
        $dates = @(foreach ($signin in $signins) {
            $raw = Get-CAInvProperty $signin 'CAInvFirstSeen' (Get-CAInvProperty $signin 'createdDateTime' $null)
            if ($null -eq $raw -or [string]::IsNullOrWhiteSpace([string]$raw)) { continue }
            $parsed = [datetimeoffset]::MinValue
            if ($raw -is [datetimeoffset]) { $raw.ToUniversalTime() }
            elseif ($raw -is [datetime]) { [datetimeoffset]::new($raw.ToUniversalTime()) }
            elseif ([datetimeoffset]::TryParse([string]$raw, [cultureinfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $parsed.ToUniversalTime() }
        })
        $oldest = if ($dates.Count -gt 0) {
            ($dates | Sort-Object | Select-Object -First 1).ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        } else { '' }

        $notCovered = [int](($open | Where-Object { $_.Category -eq 'Counted' -and $_.Class -eq 'NotCovered' } | Measure-Object -Property Weight -Sum).Sum)
        $unknownCount = [int](($open | Where-Object { $_.Category -eq 'Counted' -and $_.Class -eq 'Unknown' } | Measure-Object -Property Weight -Sum).Sum)
        $unknownNote = if ($unknownCount -gt 0) { "For $(Format-CAInvCount $unknownCount 'sign-in') the policy result was not returned or is not final: $($unknownValues -join ', ')." } else { '' }
        $facts = Add-CAInvNotReadFact -History $history -Policy
        if ($unknownNote) { $facts['Unknown results'] = $unknownNote }
        if ($failedSkipped -gt 0) { $facts['Failed sign-ins'] = "$(Format-CAInvCount $failedSkipped 'failed sign-in') without an applied policy $(if ($failedSkipped -eq 1) { 'is' } else { 'are' }) not counted: a failed sign-in gives no access." }
        if ($windowsSignIns -gt 0) { $facts['Windows sign-in'] = "$(Format-CAInvCount $windowsSignIns 'sign-in') to Windows itself (Windows Sign In) $(if ($windowsSignIns -eq 1) { 'is' } else { 'are' }) not counted: Conditional Access cannot cover those." }
        if ($emergencySignIns -gt 0) { $facts['Emergency accounts'] = "$(Format-CAInvCount $emergencySignIns 'sign-in') of configured emergency accounts $(if ($emergencySignIns -eq 1) { 'is' } else { 'are' }) shown, not counted." }
        $raw = [pscustomobject]@{ Applications = $all; Policies = @(Get-CAInvPolicyEvidence $policies) }

        if ($notCovered -gt 0) {
            $gaps = @($all | Where-Object { $_.Category -eq 'Counted' -and $_.NotCovered -gt 0 })
            $causes = @($gaps | ForEach-Object { @($_.Causes) } | Select-Object -Unique)
            $gapNames = @($gaps | ForEach-Object { if ($_.AppName) { $_.AppName } else { $_.App } })
            $steps = @(
                if ($causes -contains 'Report-only or off') { 'For **Report-only or off**: test the policy, then set it to **On** under **Entra ID** > **Conditional Access** > **Policies**.' }
                if ($causes -contains 'Conditions not met') { 'For **Conditions not met**: check the users, resources and conditions of the policy. A policy for all users and all resources (`MP.CA.Inv.Foundation-09`) closes most gaps.' }
                if ($causes -contains 'App excluded') { 'For **App excluded**: remove the app from the exclusions of the all-resources policy (`MP.CA.Inv.Foundation-12`).' }
                if ($causes -contains 'No policy evaluated') { 'For **No policy evaluated**: create a policy that covers the app and these users.' }
                'Check one sign-in under **Entra ID** > **Monitoring & health** > **Sign-in logs**, tab **Conditional Access**.'
            )
            $fix = Format-CAInvFix -Goal "bring the sign-ins to $(Format-CAInvFixName $gapNames) under a policy that is on." -Steps $steps -WatchOut 'Exclude your emergency accounts and start a new policy in **Report-only**.', 'Some Microsoft sign-ins, such as device registration, are exempt and stay in the table.', 'Old sign-ins stay in the log: a gap that you closed is no longer counted when its last sign-in falls outside the window.' -Link ([ordered]@{ 'Conditional Access gap analyzer' = 'https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-conditional-access-gap-analyzer' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'application') had sign-ins where no Conditional Access policy that is on applied." -Table $rows -Fact $facts -Expected 'Every sign-in has at least one policy result success or failure. Exceptions are emergency accounts and the Windows sign-in.' -Evidence $raw -Fix $fix
        }
        $logFix = Format-CAInvFix -Goal 'get a final policy result for these sign-ins.' -Steps @(
            'Open one of them under **Entra ID** > **Monitoring & health** > **Sign-in logs**, tab **Conditional Access**, to see the result.'
            'Run the test again later.'
        )
        # Read, but the value says nothing about the outcome: a person looks. A result that was not returned was not measured.
        if ($unknownCount -gt 0 -and $unknownValues -notcontains '(no result)') {
            $judgeFix = Format-CAInvFix -Goal 'look at these sign-ins yourself.' -Steps @(
                'Open one of them under **Entra ID** > **Monitoring & health** > **Sign-in logs**, tab **Conditional Access**.'
                'A policy that is on applied: nothing is wrong. None applied: bring the app under a policy that is on (`MP.CA.Inv.Foundation-09`).'
            )
            return Complete-CAInvTest -Investigate -Summary "No sign-in without an applied policy was proven, but the policy result of $(Format-CAInvCount $unknownCount 'sign-in') does not say whether a policy applied: $($unknownValues -join ', ')." -Table $rows -Fact $facts -Expected 'Every sign-in has at least one policy result success or failure. Exceptions are emergency accounts and the Windows sign-in.' -Evidence $raw -Fix $judgeFix
        }
        if ($unknownCount -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "No sign-in without an applied policy was proven, but $(Format-CAInvCount $unknownCount 'sign-in') $(if ($unknownCount -eq 1) { 'has' } else { 'have' }) no final policy result." -Table $rows -Fact $facts -Evidence $raw -Fix $logFix
        }
        if ($coveredCount -eq 0) {
            $noFix = 'Nothing to fix: there is no sign-in to judge.'
            if ($rows.Count -gt 0) { return Complete-CAInvTest -Passed $true -Summary 'No sign-in was left to assess.' -Table $rows -Fact $facts -Evidence $raw -Fix $noFix }
            return Complete-CAInvTest -Passed $true -Summary 'No sign-in was left to assess.' -Fact $facts -Evidence $raw -Fix $noFix
        }
        $passSummary = "$(if ($coveredCount -eq 1) { 'The only assessed sign-in' } else { "All $coveredCount assessed sign-ins" }) had a Conditional Access policy applied. $(Format-CAInvCount (Measure-CAInvSignIn $history.Rows) 'interactive sign-in') of $($history.Period) $(if ((Measure-CAInvSignIn $history.Rows) -eq 1) { 'was' } else { 'were' }) read (oldest: $oldest)."
        if ($rows.Count -gt 0) { return Complete-CAInvTest -Passed $true -Summary $passSummary -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.' }
        Complete-CAInvTest -Passed $true -Summary $passSummary -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA traffic coverage could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'AuditLog.Read.All', 'Policy.Read.All', 'User.Read.All', 'Application.Read.All') }
}
