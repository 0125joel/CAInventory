function Test-MpCAInvEvidence10 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-10',Title='No gaps in the sign-in logs',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='AzureResource',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='nist-800-53-r5:AU-4',Service='Azure',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        if ($window.Source -ne 'Log Analytics') {
            return Complete-CAInvTest -Skipped -SkipReason 'No Log Analytics workspace' -Summary "No workspace receives the Entra sign-in logs, so there is no log to check for gaps. $(Format-CAInvGoneWorkspaceNote -Window $window)".TrimEnd()
        }
        $days = [int]$window.Effective
        # Whole seconds, so the periods line up with the five-minute bins of the query.
        $now = [datetimeoffset]::FromUnixTimeSeconds([datetimeoffset]::UtcNow.ToUnixTimeSeconds())
        $start = $now.AddDays(-$days)
        $name = ([string]$window.Workspace -split '/')[-1]

        # Two proofs, each read on its own: a gap that one of them proves stays Failed when the other cannot be read.
        $unread = [System.Collections.Generic.List[string]]::new()
        $loss = $null
        try {
            $loss = Read-CAInvIngestionLoss -Start $start -Now $now
            $kept = (Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'Operation').Retention
            if ($kept -lt $days) { $unread.Add("The workspace keeps its own messages (table Operation) for $kept days, so a stop before that is not known.") }
        }
        catch {
            if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
            $unread.Add("The messages of the workspace could not be read: $($_.Exception.Message)")
        }
        $stops = @(if ($loss) { $loss.Stops })
        $silence = $null
        if ('SignInLogs' -notin @($window.Categories)) { $unread.Add('The workspace does not receive the SignInLogs category (see MP.CA.Inv.Evidence-06).') }
        if ('NonInteractiveUserSignInLogs' -notin @($window.Categories)) {
            $unread.Add('The workspace does not receive the NonInteractiveUserSignInLogs category, the only sign-in log that is busy enough to show a silent period.')
        }
        else {
            try {
                $retention = (Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'AADNonInteractiveUserSignInLogs').Retention
                # Graph keeps 30 days with Entra ID P1 and 7 without. Unknown counts as 7.
                $graphDays = try { if ((Get-CAInvLicense).EntraIdP1) { 30 } else { 7 } } catch { 7 }
                $silence = Read-CAInvLogSilence -Days $days -Start $start -Now $now -Retention $retention -GraphDays $graphDays -Explained $stops
                if ($null -eq $silence.JudgedFrom) { $unread.Add('The workspace holds no non-interactive sign-ins in this window, so a silent period cannot be recognized.') }
                # The last two hours are never judged, so a log that is complete only since then shows nothing yet.
                elseif ($silence.JudgedFrom -ge $now.UtcDateTime.AddHours(-2)) { $unread.Add('The log in the workspace has only just started, so a silent period cannot be recognized yet.') }
            }
            catch {
                if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
                $unread.Add("Silent periods could not be checked: $($_.Exception.Message)")
            }
        }

        $silent = @(if ($silence) { $silence.Proven })
        $open = @(if ($silence) { $silence.Unknown })

        $culture = [cultureinfo]::InvariantCulture
        function Format-Time($Value) { ([datetime]$Value).ToString('yyyy-MM-dd HH:mm', $culture) }
        $rows = @(
            foreach ($stop in $stops) {
                $until = if ($stop.From -eq $stop.To) { '' } elseif ($stop.Resumed) { Format-Time $stop.To } else { "$(Format-Time $stop.To) at the latest" }
                [pscustomobject]@{ 'From (UTC)' = Format-Time $stop.From; 'To (UTC)' = $until; Result = 'Gap'; Cause = $stop.Cause; Source = 'Reported by the workspace' }
            }
            foreach ($period in $silent) { [pscustomobject]@{ 'From (UTC)' = Format-Time $period.From; 'To (UTC)' = Format-Time $period.To; Result = 'Gap'; Cause = 'Not reported'; Source = 'Graph has sign-ins, the workspace has none' } }
            foreach ($period in $open) { [pscustomobject]@{ 'From (UTC)' = Format-Time $period.From; 'To (UTC)' = Format-Time $period.To; Result = 'Not known'; Cause = ''; Source = 'The workspace has no sign-ins, Graph could not confirm it' } }
        ) | Sort-Object -Property 'From (UTC)' -Descending

        # Context only: the cap that is set now, and whether Microsoft Sentinel uses this workspace. It never decides.
        $context = ''
        try {
            $cap = 0.0
            $quota = [string](Get-CAInvProperty (Read-CAInvArm -Path $window.Workspace -ApiVersion '2023-09-01') 'properties.workspaceCapping.dailyQuotaGb' '')
            if ([double]::TryParse($quota, [System.Globalization.NumberStyles]::Float, $culture, [ref]$cap)) {
                $context = if ($cap -lt 0) { ' The workspace has no daily cap now.' } else { " The workspace has a daily cap of $($cap.ToString($culture)) GB now." }
            }
        }
        catch { Write-CAInvTrace "daily cap not read error=$($_.Exception.Message)" }
        if ($loss -and $loss.Warnings.Count -gt 0) { $context += " The workspace also warned $(Format-CAInvCount $loss.Warnings.Count 'time') about its ingestion rate without saying that data was dropped." }

        $others = @(Get-CAInvProperty $window 'OtherWorkspaces' @() | ForEach-Object { ([string]$_ -split '/')[-1] })
        if ($others.Count -gt 0) {
            $context += " Not checked: $(Format-CAInvCount $others.Count 'other workspace') that also $(if ($others.Count -eq 1) { 'receives' } else { 'receive' }) sign-in logs ($($others -join ', '))."
        }

        $expected = 'The workspace reports no stop or drop of ingestion, and there is no silent period in which Graph does hold sign-ins. Raise or remove the daily cap, send less data when the rate limit dropped it, or repair the diagnostic setting.'
        $gapCount = $stops.Count + $silent.Count
        if ($gapCount -gt 0) {
            $causes = @(
                $capped = @($stops | Where-Object Cause -EQ 'Daily cap reached').Count
                $dropped = $stops.Count - $capped
                if ($capped -gt 0) {
                    $capStops = @($stops | Where-Object Cause -EQ 'Daily cap reached')
                    $hours = [Math]::Round(($capStops | ForEach-Object { ($_.To - $_.From).TotalHours } | Measure-Object -Sum).Sum, 1)
                    $latest = ($capStops | Sort-Object -Property From | Select-Object -Last 1).From
                    "the daily cap stopped collection $(Format-CAInvCount $capped 'time'), $($hours.ToString($culture)) hours in total, most recently on $(Format-Time $latest) UTC"
                }
                if ($dropped -gt 0) { "the ingestion rate limit dropped data $(Format-CAInvCount $dropped 'time')" }
                if ($silent.Count -gt 0) { "$(Format-CAInvCount $silent.Count 'silent period') while Graph does hold sign-ins" }
            ) -join '; '
            $sentinel = ''
            try {
                $states = Read-CAInvArm -Path "$($window.Workspace)/providers/Microsoft.SecurityInsights/onboardingStates" -ApiVersion '2024-03-01'
                if (@(Get-CAInvProperty $states 'value' @()).Count -gt 0) { $sentinel = ' Microsoft Sentinel uses this workspace, so its rules missed the same data.' }
            }
            catch { Write-CAInvTrace "sentinel not read error=$($_.Exception.Message)" }
            $rest = if ($unread.Count -gt 0) { " Not everything could be checked. $($unread -join ' ')" } else { '' }
            return Complete-CAInvTest -Passed $false -Summary "Workspace $name missed logs in the last $days days: $causes.$sentinel$context$rest" -Expected $expected -Table $rows -Evidence @($stops + $silent + $open)
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Gaps could not be ruled out' -Summary "Gaps in the sign-in logs could not be ruled out. $($unread -join ' ')$context"
        }
        if ($open.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'A silent period could not be checked' -Summary "Workspace $name reported no stop, but it has $(Format-CAInvCount $open.Count 'silent period') that Graph could not confirm or rule out, for example because Graph no longer keeps those days.$context" -Table $rows -Evidence $open
        }
        # The claim starts where the log is complete: before that nothing was judged.
        $since = if ($silence.JudgedFrom -gt $start.UtcDateTime.AddHours(1)) { "since $(Format-Time $silence.JudgedFrom) UTC, the first moment its log is complete" } else { "in the last $days days" }
        $assumed = if ($silence.Assumed -gt 0) { " Graph was asked about the 40 most notable quiet periods; $($silence.Assumed) smaller ones were taken as quiet too." } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Workspace $name shows no gap in the sign-in logs $($since): it reported no stop, and no silent period was found in which Graph does hold sign-ins.$assumed$context"
    }
    catch { Complete-CAInvTest -Investigate -Summary "Gaps in the sign-in logs could not be checked: $($_.Exception.Message)" }
}
