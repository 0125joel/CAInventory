function Test-MpCAInvEvidence02 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-02',Title='CA coverage gap: traffic without Conditional Access',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ServicePrincipal',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-conditional-access-gap-analyzer',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No interactive sign-ins were returned; coverage cannot be assessed.' }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $unknownStatuses = @($signins | Where-Object {
            (Get-CAInvProperty $_ 'conditionalAccessStatus' '') -notin @('success', 'failure', 'notApplied')
        })
        # The beta log returns more result values than v1.0 and than Learn lists. A report-only outcome never decides
        # coverage, including ones the docs do not name (seen: notEnoughInformationReporting, when a report-only
        # device policy could not be evaluated). Only an unrecognized result of an enforced policy is unknown.
        $knownResults = @('success', 'failure', 'notApplied', 'notEnabled', 'notAppliedAllAppsExclusion')
        $unknownEvaluations = @($signins | ForEach-Object {
            @(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()) | Where-Object {
                $result = [string](Get-CAInvProperty $_ 'result' '')
                $result -notin $knownResults -and $result -notlike 'reportOnly*' -and $result -notlike '*Reporting'
            }
        })
        if ($unknownStatuses.Count -gt 0 -or $unknownEvaluations.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some sign-ins have a missing or unrecognized Conditional Access status or policy result, so coverage cannot be determined.' -Expected 'Every sign-in reports a Conditional Access status and a result for each policy.'
        }
        $anyEvaluated = @($signins | Where-Object {
            @(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()).Count -gt 0
        }).Count -gt 0
        if (-not $anyEvaluated -and @($policies | Where-Object { $_.state -eq 'enabled' }).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Policies are on, but no sign-in shows an evaluated policy. The account that reads the logs may lack permission to see them.' -Expected 'Sign-ins show which policies were evaluated. Check the permissions of the account that reads the sign-in logs.'
        }
        $groups = @{}
        $failedSkipped = 0
        foreach ($signin in $signins) {
            if ((Get-CAInvProperty $signin 'conditionalAccessStatus' '') -ne 'notApplied') { continue }
            $weight = Measure-CAInvSignIn $signin
            # A sign-in that failed gave no access. One that fails before the user is known (for example a wrong
            # answer to a remote sign-in challenge) never reaches Conditional Access, so it is not a coverage gap.
            if ([int](Get-CAInvProperty $signin 'status.errorCode' 0) -ne 0) { $failedSkipped += $weight; continue }
            $appId = [string](Get-CAInvProperty $signin 'appId' '')
            $name = [string](Get-CAInvProperty $signin 'appDisplayName' '')
            $key = if ($appId) { $appId } elseif ($name) { $name } else { '(unknown)' }
            if (-not $groups.ContainsKey($key)) {
                $groups[$key] = [pscustomobject]@{ App = $key; AppName = $name; SignIns = 0; Evaluated = 0; ReportOnly = 0; OnlyDisabled = 0; Assessment = '' }
            }
            $group = $groups[$key]
            $group.SignIns += $weight
            $evaluated = @(Get-CAInvProperty $signin 'appliedConditionalAccessPolicies' @())
            if ($evaluated.Count -eq 0) { continue }
            $group.Evaluated += $weight
            # reportOnlyNotApplied means the report-only policy did not match either; only these three would have acted.
            $reportOnly = @($evaluated | Where-Object { $_.result -in 'reportOnlySuccess', 'reportOnlyFailure', 'reportOnlyInterrupted' }).Count -gt 0
            $enabled = @($evaluated | Where-Object { $_.result -notlike 'reportOnly*' -and $_.result -notlike '*Reporting' -and $_.result -ne 'notEnabled' }).Count -gt 0
            if ($reportOnly) { $group.ReportOnly += $weight }
            if (-not $reportOnly -and -not $enabled) { $group.OnlyDisabled += $weight }
        }
        if ($groups.Count -eq 0) {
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
            return Complete-CAInvTest -Passed $true -Summary "Every successful sign-in of the $(Measure-CAInvSignIn $signins) returned interactive sign-ins (oldest: $oldest) had Conditional Access applied.$failedNote"
        }
        $gap = $false
        foreach ($group in $groups.Values) {
            if ($group.Evaluated -eq 0) { $group.Assessment = 'No evaluated policy'; $gap = $true }
            elseif ($group.ReportOnly -gt 0) { $group.Assessment = 'Report-only evaluation'; $gap = $true }
            elseif ($group.OnlyDisabled -eq $group.Evaluated) { $group.Assessment = 'Only disabled policies'; $gap = $true }
            else { $group.Assessment = 'Policy conditions not met' }
        }
        $reason = @{
            'No evaluated policy'       = 'No policy was evaluated'
            'Report-only evaluation'    = 'Only report-only policies were evaluated'
            'Only disabled policies'    = 'Only policies that are off were evaluated'
            'Policy conditions not met' = 'Policies were evaluated, but their conditions did not match'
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
            $gaps = @($all | Where-Object { $_.Assessment -ne 'Policy conditions not met' })
            $rows = @($gaps | ForEach-Object {
                [pscustomobject]@{ App = if ($_.AppName) { $_.AppName } else { $_.App }; 'Sign-ins' = $_.SignIns; 'Why not enforced' = $reason[$_.Assessment] }
            })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'application') had sign-ins that no Conditional Access policy enforced, so those sign-ins were not subject to your policies." -Table $rows -Expected 'Every application is covered by at least one policy that is on, or the exception is deliberate.' -Evidence $all
        }
        $rows = @($all | ForEach-Object {
            [pscustomobject]@{ App = if ($_.AppName) { $_.AppName } else { $_.App }; 'Sign-ins' = $_.SignIns; 'Why not applied' = $reason[$_.Assessment] }
        })
        Complete-CAInvTest -Passed $true -Summary 'Every sign-in without Conditional Access was checked by policies that are on, and none of them matched. That is scoping by design.' -Table $rows -Evidence $all
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA traffic coverage could not be assessed: $($_.Exception.Message)" }
}
