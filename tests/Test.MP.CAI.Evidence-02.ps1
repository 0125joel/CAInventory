function Test-MpCaiEvidence02 {
    [MaesterTest(Id='MP.CAI.Evidence-02',Title='CA coverage gap: traffic without Conditional Access',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CaiSignIn)
        if ($signins.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No interactive sign-ins were returned; coverage cannot be assessed.' }
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $unknownStatuses = @($signins | Where-Object {
            (Get-CaiProperty $_ 'conditionalAccessStatus' '') -notin @('success', 'failure', 'notApplied')
        })
        $unknownEvaluations = @($signins | ForEach-Object {
            @(Get-CaiProperty $_ 'appliedConditionalAccessPolicies' @()) | Where-Object {
                [string]::IsNullOrWhiteSpace([string](Get-CaiProperty $_ 'result' ''))
            }
        })
        if ($unknownStatuses.Count -gt 0 -or $unknownEvaluations.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "Conditional Access status or policy result is missing or unrecognized for some sign-ins; coverage cannot be determined."
        }
        $anyEvaluated = @($signins | Where-Object {
            @(Get-CaiProperty $_ 'appliedConditionalAccessPolicies' @()).Count -gt 0
        }).Count -gt 0
        if (-not $anyEvaluated -and @($policies | Where-Object { $_.state -eq 'enabled' }).Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Enabled CA policies exist but no sign-in includes an evaluated policy; a permissions limitation cannot be ruled out.'
        }
        $groups = @{}
        foreach ($signin in $signins) {
            if ((Get-CaiProperty $signin 'conditionalAccessStatus' '') -ne 'notApplied') { continue }
            $appId = [string](Get-CaiProperty $signin 'appId' '')
            $name = [string](Get-CaiProperty $signin 'appDisplayName' '')
            $key = if ($appId) { $appId } elseif ($name) { $name } else { '(unknown)' }
            if (-not $groups.ContainsKey($key)) {
                $groups[$key] = [pscustomobject]@{ App = $key; SignIns = 0; Evaluated = 0; ReportOnly = 0; OnlyDisabled = 0; Assessment = '' }
            }
            $group = $groups[$key]
            $group.SignIns++
            $evaluated = @(Get-CaiProperty $signin 'appliedConditionalAccessPolicies' @())
            if ($evaluated.Count -eq 0) { continue }
            $group.Evaluated++
            $reportOnly = @($evaluated | Where-Object { $_.result -like 'reportOnly*' }).Count -gt 0
            $enabled = @($evaluated | Where-Object { $_.result -notlike 'reportOnly*' -and $_.result -ne 'notEnabled' }).Count -gt 0
            if ($reportOnly) { $group.ReportOnly++ }
            if (-not $reportOnly -and -not $enabled) { $group.OnlyDisabled++ }
        }
        if ($groups.Count -eq 0) {
            $dates = @(foreach ($signin in $signins) {
                $raw = Get-CaiProperty $signin 'createdDateTime' $null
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
            return Complete-CaiTest -Passed $true -Summary "All $($signins.Count) returned interactive sign-ins (oldest: $oldest) had Conditional Access applied. Only interactive sign-ins within the Graph sign-in log retention are covered."
        }
        $gap = $false
        foreach ($group in $groups.Values) {
            if ($group.Evaluated -eq 0) { $group.Assessment = 'No evaluated policy'; $gap = $true }
            elseif ($group.ReportOnly -gt 0) { $group.Assessment = 'Report-only evaluation'; $gap = $true }
            elseif ($group.OnlyDisabled -eq $group.Evaluated) { $group.Assessment = 'Only disabled policies'; $gap = $true }
            else { $group.Assessment = 'Policy conditions not met' }
        }
        if ($gap) {
            return Complete-CaiTest -Passed $false -Summary 'Some applications have not-applied traffic with no evaluated policy, only disabled policies or only report-only policies, so no Conditional Access was enforced. Results cover observed interactive traffic only.' -Evidence @($groups.Values)
        }
        Complete-CaiTest -Passed $true -Summary 'Not-applied traffic was evaluated by enabled policies whose conditions did not match, which is scoping by design. Results cover observed interactive traffic only.' -Evidence @($groups.Values)
    }
    catch { Complete-CaiTest -Investigate -Summary "CA traffic coverage could not be assessed: $($_.Exception.Message)" }
}
