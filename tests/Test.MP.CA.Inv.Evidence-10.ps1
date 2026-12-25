function Test-MpCAInvEvidence10 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-10',Title='No gaps in the sign-in logs',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='AzureResource',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='nist-800-53-r5:AU-4',Service='Azure',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        if ($window.Source -ne 'Log Analytics') {
            $fix = Format-CAInvFix -Goal 'send the sign-in logs to a Log Analytics workspace.' -Steps 'In **Entra ID** > **Monitoring & health** > **Diagnostic settings**, send **SignInLogs** and **NonInteractiveUserSignInLogs** to a workspace.', 'Run the test again.'
            return Complete-CAInvTest -Skipped -SkipReason 'No Log Analytics workspace' -Summary 'No workspace receives the Entra sign-in logs, so there is no log to check for gaps.' -Fact ([ordered]@{ 'Deleted workspace' = ([string](Format-CAInvGoneWorkspaceNote -Window $window)).Trim() }) -Evidence $window -Fix $fix
        }
        $days = [int]$window.Effective
        # Whole seconds, and the window starts on a whole five minutes of the clock, so the five-minute bins are the
        # same from run to run (measured: otherwise the same sign-ins gave another answer).
        $now = [datetimeoffset]::FromUnixTimeSeconds([datetimeoffset]::UtcNow.ToUnixTimeSeconds())
        $start = [datetimeoffset]::FromUnixTimeSeconds([long][Math]::Floor($now.AddDays(-$days).ToUnixTimeSeconds() / 300) * 300)
        $name = ([string]$window.Workspace -split '/')[-1]

        # Two proofs, each read on its own: a gap that one of them proves stays Failed when the other cannot be read.
        $unread = [System.Collections.Generic.List[string]]::new()
        # What the reader can do about each thing that could not be checked.
        $todo = [System.Collections.Generic.List[string]]::new()
        $access = 'Give the account read access to the workspace tables `Operation` and `AADNonInteractiveUserSignInLogs` (**Log Analytics Reader**) and Graph `AuditLog.Read.All`.'
        $send = 'In **Entra ID** > **Monitoring & health** > **Diagnostic settings**, send **SignInLogs** and **NonInteractiveUserSignInLogs** to the workspace.'
        $loss = $null
        try {
            $loss = Read-CAInvIngestionLoss -Start $start -Now $now
            $kept = (Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'Operation').Retention
            if ($kept -lt $days) { $unread.Add("The workspace keeps its own messages (table Operation) for $kept days, so a stop before that is not known."); $todo.Add('In the workspace, open **Tables**, select **Manage table** on `Operation` and raise the retention, or lower `CAInventory.LookbackDays`.') }
        }
        catch {
            if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
            $unread.Add("The messages of the workspace could not be read: $($_.Exception.Message)")
            $todo.Add($access)
        }
        $stops = @(if ($loss) { $loss.Stops })
        $silence = $null
        if ('SignInLogs' -notin @($window.Categories)) { $unread.Add('The workspace does not receive the SignInLogs category (see MP.CA.Inv.Evidence-06).'); $todo.Add($send) }
        if ('NonInteractiveUserSignInLogs' -notin @($window.Categories)) {
            $unread.Add('The workspace does not receive the NonInteractiveUserSignInLogs category, the only sign-in log that is busy enough to show a silent period.')
            $todo.Add($send)
        }
        else {
            try {
                $retention = (Read-CAInvTableRetention -WorkspaceResourceId $window.Workspace -Table 'AADNonInteractiveUserSignInLogs').Retention
                # Graph keeps 30 days with Entra ID P1 and 7 without. Unknown counts as 7.
                $graphDays = try { if ((Get-CAInvLicense).EntraIdP1) { 30 } else { 7 } } catch { 7 }
                $silence = Read-CAInvLogSilence -Days $days -Start $start -Now $now -Retention $retention -GraphDays $graphDays -Explained $stops
                if ($null -eq $silence.JudgedFrom) { $unread.Add('The workspace holds no non-interactive sign-ins in this window, so a silent period cannot be recognized.'); $todo.Add('Run the test again after sign-ins have arrived in the workspace.') }
                # The last two hours are never judged, so a log that is complete only since then shows nothing yet.
                elseif ($silence.JudgedFrom -ge $start.UtcDateTime.AddMinutes(5 * ($days * 288 - 24))) { $unread.Add('The log in the workspace has only just started, so a silent period cannot be recognized yet.'); $todo.Add('Run the test again later, when the log covers more than a few hours.') }
            }
            catch {
                if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
                $unread.Add("Silent periods could not be checked: $($_.Exception.Message)")
                $todo.Add($access)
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
        $capText = ''
        $cap = $null
        try {
            $number = 0.0
            $quota = [string](Get-CAInvProperty (Read-CAInvArm -Path $window.Workspace -ApiVersion '2023-09-01') 'properties.workspaceCapping.dailyQuotaGb' '')
            if ([double]::TryParse($quota, [System.Globalization.NumberStyles]::Float, $culture, [ref]$number)) {
                $cap = $number
                $capText = if ($cap -lt 0) { 'The workspace has no daily cap now.' } else { "The workspace has a daily cap of $($cap.ToString($culture)) GB now." }
            }
        }
        catch { Write-CAInvTrace "daily cap not read error=$($_.Exception.Message)" }
        $others = @(Get-CAInvProperty $window 'OtherWorkspaces' @() | ForEach-Object { ([string]$_ -split '/')[-1] })
        $facts = [ordered]@{
            'Daily cap' = $capText
            'Not assessed' = if ($silence -and $silence.AssessedFrom -gt $silence.JudgedFrom) { "Silent periods before $(Format-Time $silence.AssessedFrom) UTC: too old, or too close to the end of what Graph keeps, to compare with Graph. Reported stops count over the whole window." }
            'Rate warnings' = if ($loss -and $loss.Warnings.Count -gt 0) { "The workspace also warned $(Format-CAInvCount $loss.Warnings.Count 'time') about its ingestion rate without saying that data was dropped." }
            'Other workspaces' = if ($others.Count -gt 0) { "Not checked: $(Format-CAInvCount $others.Count 'other workspace') that also $(if ($others.Count -eq 1) { 'receives' } else { 'receive' }) sign-in logs ($($others -join ', ')). To check one of them, set ``CAInventory.WorkspaceId``." }
        }
        $evidence = [pscustomobject]@{
            workspace = $window.Workspace; categories = @($window.Categories); days = $days; dailyCapGb = $cap
            judgedFrom = if ($silence) { $silence.JudgedFrom }
            stops = $stops; silent = $silent; notConfirmed = $open
        }
        $link = [ordered]@{
            'Set daily cap on Log Analytics workspace' = 'https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap'
            'Monitor operational issues in your workspace' = 'https://learn.microsoft.com/en-us/azure/azure-monitor/logs/monitor-workspace'
        }

        $expected = 'The workspace reports no stop or drop of ingestion, and there is no silent period in which Graph does hold sign-ins.'
        $gapCount = $stops.Count + $silent.Count
        if ($gapCount -gt 0) {
            $capped = @($stops | Where-Object Cause -EQ 'Daily cap reached').Count
            $dropped = $stops.Count - $capped
            $causes = @(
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
                if (@(Get-CAInvProperty $states 'value' @()).Count -gt 0) { $sentinel = 'Microsoft Sentinel uses this workspace, so its rules missed the same data.' }
            }
            catch { Write-CAInvTrace "sentinel not read error=$($_.Exception.Message)" }
            $all = [ordered]@{ 'Cause' = "$causes."; 'Sentinel' = $sentinel }
            foreach ($label in $facts.Keys) { $all[$label] = $facts[$label] }
            if ($unread.Count -gt 0) { $all['Also unchecked'] = "Not everything could be checked. $($unread -join ' ')" }
            $steps = @(
                if ($capped -gt 0) {
                    if ($null -ne $cap -and $cap -lt 0) { 'The daily cap is already off; wait until the gap leaves the window.' }
                    else { "In the Azure portal, open workspace $(Format-CAInvFixName $name) > **Usage and estimated costs** > **Daily cap**, and raise it or turn it off." }
                    'Find which table grew and filter that data before it comes in.'
                }
                if ($dropped -gt 0) { 'Look in **Workspace insights** which table sends the most data, and send less of it.' }
                if ($silent.Count -gt 0) { "In **Entra ID** > **Monitoring & health** > **Diagnostic settings**, check that both sign-in log categories still go to $(Format-CAInvFixName $name), and check the audit log for changes." }
                'Create an alert on the event **Data collection stopped** in this workspace.'
                $rest = @($todo | Select-Object -Unique | Where-Object { $_ -notlike 'Run the test again*' })
                if ($rest.Count -gt 0) { "For what is listed under **Also unchecked**: $($rest -join ' ')" }
            )
            $fix = Format-CAInvFix -Goal 'prevent the next gap.' -Steps $steps -WatchOut 'Lost data cannot be brought back. This stays Failed until the gap is older than `CAInventory.LookbackDays`.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Workspace $name missed sign-in logs in the last $days days: $(Format-CAInvCount $gapCount 'gap')." -Expected $expected -Table $rows -Fact $all -Evidence $evidence -Fix $fix
        }
        if ($unread.Count -gt 0) {
            $why = [ordered]@{ 'Why' = $unread -join ' ' }
            foreach ($label in $facts.Keys) { $why[$label] = $facts[$label] }
            $fix = Format-CAInvFix -Goal 'give the check a complete log to judge.' -Steps @(@($todo | Select-Object -Unique) + @(if (@($todo | Where-Object { $_ -like 'Run the test again*' }).Count -eq 0) { 'Run the test again.' }))
            return Complete-CAInvTest -Skipped -SkipReason 'Gaps could not be ruled out' -Summary 'Gaps in the sign-in logs could not be ruled out.' -Fact $why -Evidence $evidence -Fix $fix
        }
        if ($open.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'confirm or rule out the silent periods in the table.' -Steps @(
                'Check the Entra audit log and the diagnostic settings for changes in those periods.'
                'If Graph could not be read, grant `AuditLog.Read.All` and run the test again.'
            )
            return Complete-CAInvTest -Skipped -SkipReason 'A silent period could not be checked' -Summary "Workspace $name reported no stop, but Graph could not confirm or rule out $(Format-CAInvCount $open.Count 'silent period')." -Table $rows -Fact $facts -Evidence $evidence -Fix $fix
        }
        # The claim starts where the log is complete: before that nothing was judged.
        $since = if ($silence.AssessedFrom -gt $silence.JudgedFrom) { "since $(Format-Time $silence.AssessedFrom) UTC" } elseif ($silence.JudgedFrom -gt $start.UtcDateTime.AddHours(1)) { "since $(Format-Time $silence.JudgedFrom) UTC, the first moment its log is complete" } else { "in the last $days days" }
        if ($silence.Assumed -gt 0) { $facts['Assumed quiet'] = "Graph was asked about the 40 most notable quiet periods; $($silence.Assumed) smaller ones were taken as quiet too." }
        Complete-CAInvTest -Passed $true -Summary "Workspace $name shows no gap in the sign-in logs $($since)." -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Gaps in the sign-in logs could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvLogWindowFix -Message $_.Exception.Message -Fallback (Format-CAInvFix -Goal 'let the check read the workspace.' -Steps 'Connect Azure with `Connect-AzAccount` to the same tenant.', 'Give that account read access to the diagnostic settings and the workspace (**Log Analytics Reader**) and Graph `AuditLog.Read.All`.', 'Run the test again.')) }
}
