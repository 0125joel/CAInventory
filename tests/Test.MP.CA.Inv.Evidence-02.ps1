function Test-MpCAInvEvidence02 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-02',Title='CA coverage gap: traffic without Conditional Access',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ServicePrincipal',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-conditional-access-gap-analyzer',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No interactive sign-ins were returned; coverage cannot be assessed.' }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # Coverage is read per policy result in each sign-in, not from conditionalAccessStatus: Learn says that status
        # can show success when no policy applied. A result value this check does not know is named in the result.
        $unknownValues = [System.Collections.Generic.SortedSet[string]]::new()
        # Conditional Access protects sign-ins to cloud resources, not the Windows sign-in itself (Microsoft Learn,
        # monitoring-health/reports-faq), so no policy can close this one.
        $windowsSignInApp = '38aa3b87-a06d-4817-b275-7a316988d93b'
        $windowsSignIns = 0
        $anyEvaluated = @($signins | Where-Object {
            @(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()).Count -gt 0
        }).Count -gt 0
        if (-not $anyEvaluated -and @($policies | Where-Object { $_.state -eq 'enabled' }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary 'Policies are on, but no sign-in shows an evaluated policy, so coverage could not be measured. Graph leaves the policies out when the account that reads the logs lacks Policy.Read.All or a role that may read Conditional Access.'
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
        foreach ($signin in $signins) {
            $weight = Measure-CAInvSignIn $signin
            $evaluated = @(Get-CAInvProperty $signin 'appliedConditionalAccessPolicies' @())
            $class = if ($evaluated.Count -eq 0) { 'NotCovered' } else { Get-Evidence02Class $evaluated }
            if ($class -eq 'Covered') { $coveredCount += $weight; continue }
            # A sign-in that failed gave no access. One that fails before the user is known (for example a wrong
            # answer to a remote sign-in challenge) never reaches Conditional Access, so it is not a coverage gap.
            if ([int](Get-CAInvProperty $signin 'status.errorCode' 0) -ne 0) { $failedSkipped += $weight; continue }
            $appId = [string](Get-CAInvProperty $signin 'appId' '')
            $category = if ($appId -eq $windowsSignInApp) { 'Windows sign-in' } else { 'Counted' }
            if ($category -eq 'Windows sign-in') { $windowsSignIns += $weight }
            $open.Add([pscustomobject]@{ SignIn = $signin; Weight = $weight; Class = $class; Category = $category; Evaluated = $evaluated })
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
        foreach ($item in $open) {
            $name = [string](Get-CAInvProperty $item.SignIn 'appDisplayName' '')
            $appId = [string](Get-CAInvProperty $item.SignIn 'appId' '')
            $key = if ($appId) { $appId } elseif ($name) { $name } else { '(unknown)' }
            $groupKey = "$key|$($item.Category)"
            if (-not $groups.ContainsKey($groupKey)) {
                $groups[$groupKey] = [pscustomobject]@{ App = $key; AppName = $name; Category = $item.Category; SignIns = 0; NotCovered = 0
                    Users = [System.Collections.Generic.SortedSet[string]]::new(); Results = [System.Collections.Generic.SortedSet[string]]::new() }
            }
            $group = $groups[$groupKey]
            $group.SignIns += $item.Weight
            if ($item.Class -eq 'NotCovered') { $group.NotCovered += $item.Weight }
            if ($item.Category -eq 'Counted' -and $item.Class -eq 'Unknown') {
                foreach ($value in @($item.Evaluated | ForEach-Object { [string](Get-CAInvProperty $_ 'result' '') } | Where-Object { $_ -notin @('notApplied', 'notEnabled', 'notAppliedAllAppsExclusion') -and $_ -notlike 'reportOnly*' })) {
                    [void]$unknownValues.Add($(if ($value) { $value } else { '(no result)' }))
                }
            }
            $upn = [string](Get-CAInvProperty $item.SignIn 'userPrincipalName' '')
            if ($upn) { [void]$group.Users.Add($upn) }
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
                Users = if ($users.Count -gt 5) { "$($users[0..4] -join ', ') and $($users.Count - 5) more" } else { $users -join ', ' }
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
        $failedNote = if ($failedSkipped -gt 0) { " $(Format-CAInvCount $failedSkipped 'failed sign-in') without an applied policy $(if ($failedSkipped -eq 1) { 'is' } else { 'are' }) not counted, because Conditional Access applies after the first factor and a failed sign-in gives no access." } else { '' }
        $windowsNote = if ($windowsSignIns -gt 0) { " $(Format-CAInvCount $windowsSignIns 'sign-in') to Windows itself (Windows Sign In) $(if ($windowsSignIns -eq 1) { 'is' } else { 'are' }) not counted, because Conditional Access cannot cover those." } else { '' }
        $emergencyNote = if ($emergencySignIns -gt 0) { " $(Format-CAInvCount $emergencySignIns 'sign-in') of configured emergency accounts $(if ($emergencySignIns -eq 1) { 'is' } else { 'are' }) shown, not counted." } else { '' }
        $unknownNote = if ($unknownCount -gt 0) { " For $(Format-CAInvCount $unknownCount 'sign-in') the policy result was not returned or is not final: $($unknownValues -join ', ')." } else { '' }
        $notes = "$failedNote$windowsNote$emergencyNote"

        if ($notCovered -gt 0) {
            $apps = @($all | Where-Object { $_.Category -eq 'Counted' -and $_.NotCovered -gt 0 }).Count
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $apps 'application') had sign-ins where no enabled Conditional Access policy applied (no policy result success or failure), so those sign-ins were not subject to your policies.$unknownNote$notes" -Table $rows -Expected 'Every sign-in is covered by at least one enabled policy that applied (result success or failure). Exceptions are configured emergency accounts and the Windows sign-in itself.' -Evidence $all
        }
        if ($unknownCount -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason "Policy result not returned for $(Format-CAInvCount $unknownCount 'sign-in')" -Summary "No sign-in without an applied policy was proven.$unknownNote$notes" -Table $rows -Evidence $all
        }
        if ($coveredCount -eq 0) {
            if ($rows.Count -gt 0) { return Complete-CAInvTest -Skipped -SkipReason 'No sign-in to assess' -Summary "No sign-in was left to assess.$notes" -Table $rows -Evidence $all }
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-in to assess' -Summary "No sign-in was left to assess.$notes"
        }
        $passSummary = "Every assessed sign-in of the $(Measure-CAInvSignIn $signins) returned interactive sign-ins (oldest: $oldest) had at least one enabled Conditional Access policy applied.$notes"
        if ($rows.Count -gt 0) { return Complete-CAInvTest -Passed $true -Summary $passSummary -Table $rows -Evidence $all }
        Complete-CAInvTest -Passed $true -Summary $passSummary
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA traffic coverage could not be assessed: $($_.Exception.Message)" }
}
