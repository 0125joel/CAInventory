function Test-MpCAInvEvidence02 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-02',Title='CA coverage gap: traffic without Conditional Access',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ServicePrincipal',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-conditional-access-gap-analyzer',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No interactive sign-ins were returned; coverage cannot be assessed.' }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # The beta log returns more result values than v1.0 and than Learn lists. A value this check does not know
        # never hides a gap that other sign-ins prove, and never counts as one: it is named in the result instead.
        $knownStatuses = @('success', 'failure', 'notApplied')
        $knownResults = @('success', 'failure', 'notApplied', 'notEnabled', 'notAppliedAllAppsExclusion')
        $unknownValues = [System.Collections.Generic.SortedSet[string]]::new()
        $unknownSignIns = 0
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
        $groups = @{}
        $failedSkipped = 0
        foreach ($signin in $signins) {
            $status = [string](Get-CAInvProperty $signin 'conditionalAccessStatus' '')
            if ($status -in @('success', 'failure')) { continue }
            $weight = Measure-CAInvSignIn $signin
            # A sign-in that failed gave no access. One that fails before the user is known (for example a wrong
            # answer to a remote sign-in challenge) never reaches Conditional Access, so it is not a coverage gap.
            if ([int](Get-CAInvProperty $signin 'status.errorCode' 0) -ne 0) { $failedSkipped += $weight; continue }
            $appId = [string](Get-CAInvProperty $signin 'appId' '')
            if ($appId -eq $windowsSignInApp) { $windowsSignIns += $weight; continue }
            if ($status -notin $knownStatuses) {
                $unknownSignIns += $weight
                [void]$unknownValues.Add($(if ($status) { $status } else { '(no status)' }))
                continue
            }
            $name = [string](Get-CAInvProperty $signin 'appDisplayName' '')
            $key = if ($appId) { $appId } elseif ($name) { $name } else { '(unknown)' }
            if (-not $groups.ContainsKey($key)) {
                $groups[$key] = [pscustomobject]@{ App = $key; AppName = $name; SignIns = 0; NoPolicy = 0; ReportOnly = 0; OnlyDisabled = 0; Unknown = 0; NotMatched = 0; Assessment = '' }
            }
            $group = $groups[$key]
            $group.SignIns += $weight
            $evaluated = @(Get-CAInvProperty $signin 'appliedConditionalAccessPolicies' @())
            # Each sign-in is judged on its own, so one that was evaluated never hides one of the same app that was not.
            if ($evaluated.Count -eq 0) { $group.NoPolicy += $weight; continue }
            # reportOnlyNotApplied means the report-only policy did not match either; only these three would have acted.
            $reportOnly = @($evaluated | Where-Object { $_.result -in 'reportOnlySuccess', 'reportOnlyFailure', 'reportOnlyInterrupted' }).Count -gt 0
            $enabled = @($evaluated | Where-Object { $_.result -notlike 'reportOnly*' -and $_.result -notlike '*Reporting' -and $_.result -ne 'notEnabled' }).Count -gt 0
            $unknown = @($evaluated | ForEach-Object { [string](Get-CAInvProperty $_ 'result' '') } | Where-Object { $_ -notin $knownResults -and $_ -notlike 'reportOnly*' -and $_ -notlike '*Reporting' })
            if ($reportOnly) { $group.ReportOnly += $weight }
            elseif ($unknown.Count -gt 0) {
                $group.Unknown += $weight
                $unknownSignIns += $weight
                foreach ($value in $unknown) { [void]$unknownValues.Add($(if ($value) { $value } else { '(no result)' })) }
            }
            elseif ($enabled) { $group.NotMatched += $weight }
            else { $group.OnlyDisabled += $weight }
        }
        $windowsNote = if ($windowsSignIns -gt 0) { " $(Format-CAInvCount $windowsSignIns 'sign-in') to Windows itself (Windows Sign In) $(if ($windowsSignIns -eq 1) { 'is' } else { 'are' }) not counted, because Conditional Access cannot cover those." } else { '' }
        if ($groups.Count -eq 0 -and $unknownSignIns -eq 0) {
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
            $failedNote = if ($failedSkipped -gt 0) { " $(Format-CAInvCount $failedSkipped 'failed sign-in') without Conditional Access $(if ($failedSkipped -eq 1) { 'is' } else { 'are' }) not counted, because a failed sign-in gives no access." } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "Every successful sign-in of the $(Measure-CAInvSignIn $signins) returned interactive sign-ins (oldest: $oldest) had Conditional Access applied.$failedNote$windowsNote"
        }
        $gap = $false
        foreach ($group in $groups.Values) {
            $why = @(
                [pscustomobject]@{ Name = 'No evaluated policy'; Count = $group.NoPolicy }
                [pscustomobject]@{ Name = 'Report-only evaluation'; Count = $group.ReportOnly }
                [pscustomobject]@{ Name = 'Only disabled policies'; Count = $group.OnlyDisabled }
            ) | Where-Object { $_.Count -gt 0 } | Sort-Object Count -Descending -Stable | Select-Object -First 1
            $group.Assessment = if ($why) { $why.Name } elseif ($group.Unknown -gt 0) { 'Unknown result' } else { 'Policy conditions not met' }
            if ($why) { $gap = $true }
        }
        $unknownNote = if ($unknownSignIns -gt 0) { " For $(Format-CAInvCount $unknownSignIns 'sign-in') it is not known, because Graph returned a Conditional Access value this check does not recognize: $($unknownValues -join ', ')." } else { '' }
        $reason = @{
            'No evaluated policy'       = 'No policy was evaluated'
            'Report-only evaluation'    = 'A report-only policy would have acted, but no policy that is on applied'
            'Only disabled policies'    = 'Only policies that are off were evaluated'
            'Policy conditions not met' = 'Policies were evaluated, but their conditions did not match'
            'Unknown result'            = 'Graph returned a policy result this check does not recognize'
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
        if ($gap) {
            $gaps = @($all | Where-Object { $_.Assessment -notin @('Policy conditions not met', 'Unknown result') })
            $rows = @($gaps | ForEach-Object {
                [pscustomobject]@{ App = if ($_.AppName) { $_.AppName } else { $_.App }; 'Sign-ins' = $_.NoPolicy + $_.ReportOnly + $_.OnlyDisabled; 'Why not enforced' = $reason[$_.Assessment] }
            })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'application') had sign-ins that no Conditional Access policy enforced, so those sign-ins were not subject to your policies.$unknownNote$windowsNote" -Table $rows -Expected 'Every application is covered by at least one policy that is on, or the exception is deliberate.' -Evidence $all
        }
        $rows = @($all | ForEach-Object {
            [pscustomobject]@{ App = if ($_.AppName) { $_.AppName } else { $_.App }; 'Sign-ins' = $_.SignIns; 'Why not applied' = $reason[$_.Assessment] }
        })
        if ($unknownSignIns -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "No coverage gap was proven, but coverage could not be fully measured.$unknownNote$windowsNote" -Table $rows -Evidence $all
        }
        Complete-CAInvTest -Passed $true -Summary "Every sign-in without Conditional Access was checked by policies that are on, and none of them matched. That is scoping by design.$windowsNote" -Table $rows -Evidence $all
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA traffic coverage could not be assessed: $($_.Exception.Message)" }
}
