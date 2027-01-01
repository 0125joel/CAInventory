function Test-MpCAInvEmergency10 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-10',Title='Alert when an emergency account signs in',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1078.004',Service='Azure',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access#monitor-sign-in-and-audit-logs',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    # A person who confirmed that another tool raises the alert is enough, as Emergency-06 does for its procedure.
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Emergency-10' -ValidDays 90
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "A person confirmed on $($confirmation.Date) that another tool raises an alert when an emergency account signs in. The confirmation expires on $($confirmation.Expires)." -Evidence ([pscustomobject]@{ Setting = 'CAInventory.ManualConfirmations'; Confirmation = $confirmation }) -Fix 'Nothing to fix.'
    }

    $link = [ordered]@{ 'Monitor sign-in and audit logs' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access#monitor-sign-in-and-audit-logs' }
    $confirmStep = 'Another tool raises this alert? Test it, and add `MP.CA.Inv.Emergency-10=yyyy-MM-dd` to `CAInventory.ManualConfirmations`. It is valid for 90 days.'
    $azureFix = Format-CAInvFix -Goal 'let the check read the workspace and the alert rules.' -Steps @(
        'Connect Azure with `Connect-AzAccount` to the same tenant.'
        'Give that account **Reader** on the subscription of the workspace, and **Log Analytics Reader** on the workspace.'
        'Run the test again.'
    )

    # The alert steps of Learn: a custom log search on the sign-ins of the accounts that have no alert yet.
    function Get-Emergency10AlertStep([string[]]$Ids) {
        $query = 'SigninLogs | where ' + (@($Ids | ForEach-Object { "UserId == `"$_`"" }) -join ' or ') + ' | project TimeGenerated, UserPrincipalName, UserId, IPAddress, ResultType, ResultDescription'
        @(
            'In the workspace, create an alert rule in Azure Monitor with **Custom log search**, and use this query: `' + $query + '`'
            'Set the threshold to Greater than 0, and a lookback at least as long as the evaluation frequency.'
            'Attach an action group that is on and has an e-mail or SMS receiver.'
            'Sign in with an emergency account to test it, and check that the alert goes off.'
        )
    }
    # Comment lines are not part of the query.
    function Get-Emergency10Query([string]$Text) {
        (@($Text -split "`n" | Where-Object { $_.TrimStart() -notlike '//*' })) -join "`n"
    }
    function Test-Emergency10Mention([string]$Text, [string]$Value) {
        [bool]($Value -and $Text.IndexOf($Value, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
    }
    # The field has to fit the value: UserId holds object ids, UserPrincipalName holds names. The other way round never matches.
    function Test-Emergency10Named($Item, $Account) {
        $own = if ($Item.Field -eq 'UserId') { [string]$Account.id } else { [string]$Account.userPrincipalName }
        $own -and [string]$Item.Value -ieq $own
    }
    function Test-Emergency10Number($Value, [double]$Expected) {
        $number = 0.0
        ($null -ne $Value) -and [double]::TryParse([string]$Value, [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$number) -and $number -eq $Expected
    }
    function ConvertTo-Emergency10Span($Text) {
        try { [System.Xml.XmlConvert]::ToTimeSpan([string]$Text) } catch { $null }
    }
    # The look-back covers the evaluation frequency: a shorter window misses the sign-ins between two runs.
    function Test-Emergency10Span($Window, $Frequency) {
        $span = ConvertTo-Emergency10Span $Window
        $every = ConvertTo-Emergency10Span $Frequency
        [bool]($span -and $every -and $span -ge $every)
    }
    # The values that the one where of the query compares, with the operator. $null when the query has more in it.
    # Only a pipe of project, sort by or order by, and exactly one where, is judged; anything else is left to a person.
    function Get-Emergency10Items([string]$Query) {
        $parts = @($Query -split '\|' | ForEach-Object { ($_ -replace '\s+', ' ').Trim() })
        if ($parts.Count -lt 2 -or $parts[0] -cne 'SigninLogs') { return $null }
        $wheres = [System.Collections.Generic.List[string]]::new()
        foreach ($part in $parts[1..($parts.Count - 1)]) {
            if ($part -cmatch '^(project|sort by|order by) ') { continue }
            if ($part -cmatch '^where ') { $wheres.Add($part.Substring(6)); continue }
            return $null
        }
        if ($wheres.Count -ne 1) { return $null }
        $where = $wheres[0].Trim()
        # A list, because a return inside a foreach that is assigned still gives what it already collected.
        $items = [System.Collections.Generic.List[object]]::new()
        $quoted = '(?:"[^"]*"|''[^'']*'')'
        $in = [regex]::Match($where, '^(UserId|UserPrincipalName)\s+(in~|in)\s*\((.*)\)$')
        if ($in.Success) {
            foreach ($piece in ($in.Groups[3].Value -split ',')) {
                $text = $piece.Trim()
                if ($text -cnotmatch ('^' + $quoted + '$')) { return $null }
                $items.Add([pscustomobject]@{ Field = $in.Groups[1].Value; Op = $in.Groups[2].Value; Value = $text.Substring(1, $text.Length - 2) })
            }
        }
        else {
            $equal = '^(UserId|UserPrincipalName)\s+(==|=~)\s*(' + $quoted + ')$'
            foreach ($term in [regex]::Split($where, '\s+or\s+')) {
                $match = [regex]::Match($term.Trim(), $equal)
                if (-not $match.Success) { return $null }
                $text = $match.Groups[3].Value
                $items.Add([pscustomobject]@{ Field = $match.Groups[1].Value; Op = $match.Groups[2].Value; Value = $text.Substring(1, $text.Length - 2) })
            }
        }
        if ($items.Count -eq 0) { return $null }
        $items.ToArray()
    }

    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'No emergency accounts are configured.' -Evidence $accounts -Fix (Get-CAInvEmergencyNoneFix) }

        # Read-CAInvEmergencyAccount leaves out an entry that does not exist. An account that is not there cannot be judged.
        $absent = @((Resolve-CAInvEmergencyAccount).Missing)

        $window = Read-CAInvLogWindow
        if (-not $window.Workspace -or 'SignInLogs' -notin @($window.Categories)) {
            $steps = @('In **Entra ID** > **Monitoring & health** > **Diagnostic settings**, send **SignInLogs** to a Log Analytics workspace.') + @(Get-Emergency10AlertStep @($accounts | ForEach-Object { [string]$_.id })) + @($confirmStep)
            return Complete-CAInvTest -Investigate -Summary 'No workspace gets the interactive sign-in logs, so Azure Monitor and Microsoft Sentinel cannot raise this alert.' -Fix (Format-CAInvFix -Goal 'send the sign-in logs to a workspace first, then set up the alert.' -Steps $steps -Link $link)
        }
        $workspaceId = [string]$window.Workspace
        $workspaceName = ($workspaceId -split '/')[-1]
        $subscription = ($workspaceId -split '/')[2]

        # Two sources, each read on its own. Microsoft Sentinel answers 404 when it is not onboarded: no rules there, and no error.
        $rules = [System.Collections.Generic.List[object]]::new()
        $unread = [System.Collections.Generic.List[string]]::new()
        $azureError = $null
        $sentinelError = $null
        try {
            $list = Read-CAInvArm -Path "/subscriptions/$subscription/providers/Microsoft.Insights/scheduledQueryRules" -ApiVersion '2023-12-01'
            foreach ($rule in @(Get-CAInvProperty $list 'value' @())) {
                if (@(Get-CAInvProperty $rule 'properties.scopes' @() | Where-Object { [string]$_ -ieq $workspaceId }).Count -eq 0) { continue }
                $rules.Add([pscustomobject]@{
                    Source = 'Azure Monitor'; RuleKind = 'Scheduled query'; Id = [string](Get-CAInvProperty $rule 'id' ''); Name = [string](Get-CAInvProperty $rule 'name' '')
                    Enabled = (Get-CAInvProperty $rule 'properties.enabled' $false) -eq $true
                    Queries = @(@(Get-CAInvProperty $rule 'properties.criteria.allOf' @()) | ForEach-Object { [string](Get-CAInvProperty $_ 'query' '') })
                    Raw = $rule
                })
            }
        }
        catch {
            if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
            $azureError = $_.Exception.Message
        }
        $sentinelOn = $false
        try {
            $onboarding = Read-CAInvArm -Path "$workspaceId/providers/Microsoft.SecurityInsights/onboardingStates" -ApiVersion '2024-03-01'
            $sentinelOn = @(Get-CAInvProperty $onboarding 'value' @()).Count -gt 0
        }
        catch {
            if ($_.Exception.Message -notmatch 'HTTP 404\.') {
                if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
                $sentinelError = $_.Exception.Message
            }
        }
        if ($sentinelOn) {
            try {
                $alertRules = Read-CAInvArm -Path "$workspaceId/providers/Microsoft.SecurityInsights/alertRules" -ApiVersion '2024-03-01'
                foreach ($rule in @(Get-CAInvProperty $alertRules 'value' @())) {
                    $kind = [string](Get-CAInvProperty $rule 'kind' '')
                    if ($kind -notin 'Scheduled', 'NRT') { continue }
                    $rules.Add([pscustomobject]@{
                        Source = 'Microsoft Sentinel'; RuleKind = $kind; Id = [string](Get-CAInvProperty $rule 'id' ''); Name = [string](Get-CAInvProperty $rule 'properties.displayName' (Get-CAInvProperty $rule 'name' ''))
                        Enabled = (Get-CAInvProperty $rule 'properties.enabled' $false) -eq $true
                        Queries = @([string](Get-CAInvProperty $rule 'properties.query' ''))
                        Raw = $rule
                    })
                }
            }
            catch {
                if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
                $sentinelError = $_.Exception.Message
            }
        }
        if ($azureError -and $sentinelError) { throw "Alert rules could not be read. Azure Monitor: $azureError Microsoft Sentinel: $sentinelError" }
        if ($azureError) { $unread.Add("Azure Monitor rules could not be read: $azureError") }
        if ($sentinelError) { $unread.Add("Microsoft Sentinel rules could not be read: $sentinelError") }

        # A rule counts for an account only when every part holds. The reason of the first part that fails goes in the table.
        $judged = [System.Collections.Generic.List[object]]::new()
        foreach ($rule in $rules) {
            $text = (@($rule.Queries | ForEach-Object { Get-Emergency10Query ([string]$_) })) -join "`n"
            $mentions = @($accounts | Where-Object { (Test-Emergency10Mention $text ([string]$_.id)) -or (Test-Emergency10Mention $text ([string]$_.userPrincipalName)) })
            # A rule that names no account is not one of this test's rules.
            if ($mentions.Count -eq 0) { continue }
            $raw = $rule.Raw
            $named = $mentions
            $reason = $null
            $groups = @()
            $incident = $null
            $partial = $false
            $thresholdText = 'None'
            $windowText = 'Continuous'
            if (-not $rule.Enabled) { $reason = 'is off' }
            elseif (@($rule.Queries).Count -gt 1) { $reason = 'has several conditions' }
            else {
                $items = Get-Emergency10Items $text
                if ($null -eq $items) { $reason = 'has more in its query than the accounts' }
                else {
                    # Only the values of the where name an account. An account named only elsewhere in the query does not count.
                    $named = @($accounts | Where-Object { $account = $_; @($items | Where-Object { Test-Emergency10Named $_ $account }).Count -gt 0 })
                    # The log holds ids and user principal names in lower case, and == and in compare case.
                    $capital = @($items | Where-Object { $item = $_; $item.Op -cin @('==', 'in') -and [string]$item.Value -cne ([string]$item.Value).ToLowerInvariant() -and @($accounts | Where-Object { Test-Emergency10Named $item $_ }).Count -gt 0 })
                    if ($named.Count -eq 0) { $named = $mentions; $reason = 'compares the account with the wrong field' }
                    elseif ($capital.Count -gt 0) { $reason = 'compares the name with capitals' }
                    else {
                        if ($rule.Source -eq 'Azure Monitor') {
                            $criterion = @(Get-CAInvProperty $raw 'properties.criteria.allOf' @())[0]
                            $operator = [string](Get-CAInvProperty $criterion 'operator' '')
                            $threshold = Get-CAInvProperty $criterion 'threshold' $null
                            $aggregation = [string](Get-CAInvProperty $criterion 'timeAggregation' '')
                            $failing = Get-CAInvProperty $criterion 'failingPeriods' $null
                            $firstSignIn = (($operator -ceq 'GreaterThan' -and (Test-Emergency10Number $threshold 0)) -or ($operator -ceq 'GreaterThanOrEqual' -and (Test-Emergency10Number $threshold 1))) -and $aggregation -ceq 'Count' -and ($null -eq $failing -or (Test-Emergency10Number (Get-CAInvProperty $failing 'minFailingPeriodsToAlert' $null) 1))
                            $thresholdText = "$operator $threshold, $aggregation"
                            # overrideQueryTimeRange replaces windowSize when it is set.
                            $override = [string](Get-CAInvProperty $raw 'properties.overrideQueryTimeRange' '')
                            $span = if ($override) { $override } else { [string](Get-CAInvProperty $raw 'properties.windowSize' '') }
                            $frequency = [string](Get-CAInvProperty $raw 'properties.evaluationFrequency' '')
                            $windowText = "$span, every $frequency"
                            $allTime = Test-Emergency10Span $span $frequency
                            # Learn splits by a dimension, with every value. A choice of values leaves sign-ins out.
                            $partial = @(@(Get-CAInvProperty $criterion 'dimensions' @()) | Where-Object { $_ -and ([string](Get-CAInvProperty $_ 'operator' '') -ne 'Include' -or '*' -notin @(Get-CAInvProperty $_ 'values' @())) }).Count -gt 0
                        }
                        else {
                            $operator = [string](Get-CAInvProperty $raw 'properties.triggerOperator' '')
                            $threshold = Get-CAInvProperty $raw 'properties.triggerThreshold' $null
                            $firstSignIn = $rule.RuleKind -ne 'Scheduled' -or ($operator -ceq 'GreaterThan' -and (Test-Emergency10Number $threshold 0))
                            $allTime = $true
                            if ($rule.RuleKind -eq 'Scheduled') {
                                $span = [string](Get-CAInvProperty $raw 'properties.queryPeriod' '')
                                $frequency = [string](Get-CAInvProperty $raw 'properties.queryFrequency' '')
                                $thresholdText = "$operator $threshold"
                                $windowText = "$span, every $frequency"
                                $allTime = Test-Emergency10Span $span $frequency
                            }
                        }
                        if (-not $firstSignIn) { $reason = 'does not go off at the first sign-in' }
                        elseif (-not $allTime) { $reason = 'skips part of the time' }
                        elseif ($partial) { $reason = 'looks at chosen values of a dimension only' }
                        elseif ($rule.Source -eq 'Azure Monitor') {
                            # Each action group is read on its own: one that cannot be read does not hide one that reaches somebody.
                            foreach ($groupId in @(Get-CAInvProperty $raw 'properties.actions.actionGroups' @())) {
                                try {
                                    $group = Read-CAInvArm -Path ([string]$groupId) -ApiVersion '2023-01-01'
                                    $properties = Get-CAInvProperty $group 'properties' $null
                                    $receivers = 0
                                    if ($properties) {
                                        foreach ($property in @($properties.PSObject.Properties | Where-Object { $_.Name -like '*Receivers' })) {
                                            # Only mail and SMS have a status. A receiver that is not Enabled gets nothing (Azure Monitor REST reference).
                                            $receivers += @($property.Value | Where-Object { $_ -and [string](Get-CAInvProperty $_ 'status' 'Enabled') -eq 'Enabled' }).Count
                                        }
                                    }
                                    $groups += [pscustomobject]@{ Name = [string](Get-CAInvProperty $group 'name' ''); Enabled = (Get-CAInvProperty $properties 'enabled' $false) -eq $true; Receivers = $receivers; Error = $false }
                                }
                                catch {
                                    if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }
                                    $groups += [pscustomobject]@{ Name = ([string]$groupId -split '/')[-1]; Enabled = $false; Receivers = 0; Error = $true }
                                }
                            }
                            if (@($groups | Where-Object { $_.Enabled -and $_.Receivers -gt 0 }).Count -eq 0) {
                                $reason = if (@($groups | Where-Object { $_.Error }).Count -gt 0) { 'its action group could not be read' } else { 'reaches nobody' }
                            }
                        }
                        else {
                            $incident = (Get-CAInvProperty $raw 'properties.incidentConfiguration.createIncident' $false) -eq $true
                            if (-not $incident) { $reason = 'makes no incident' }
                        }
                    }
                }
            }
            $judged.Add([pscustomobject]@{
                Name = $rule.Name; Source = $rule.Source; RuleKind = $rule.RuleKind; Id = $rule.Id; Enabled = $rule.Enabled
                Reason = $reason; Counted = ($null -eq $reason); Accounts = @($named | ForEach-Object { [string]$_.id })
                Query = ($rule.Queries -join "`n"); Threshold = $thresholdText; Window = $windowText; Groups = $groups; Incident = $incident
            })
        }

        # The rule of an account is the first rule that counts for it.
        $covered = @{}
        foreach ($entry in @($judged | Where-Object { $_.Counted })) {
            foreach ($id in $entry.Accounts) { if (-not $covered.ContainsKey($id)) { $covered[$id] = $entry.Name } }
        }
        $accountRows = @(foreach ($account in $accounts) {
            $found = $covered[[string]$account.id]
            [pscustomobject]@{ Account = [string]$account.userPrincipalName; 'Alert rule' = $(if ($found) { $found } else { '-' }); Result = $(if ($found) { 'Alert' } else { 'No alert found' }) }
        })
        $ruleRows = @($judged | ForEach-Object { [pscustomobject]@{ Rule = $_.Name; Kind = $_.Source; State = $(if ($_.Enabled) { 'On' } else { 'Off' }); Counted = $(if ($_.Counted) { 'Yes' } else { $_.Reason }) } })
        $raw = [pscustomobject]@{
            Workspace = $workspaceId
            Rules = @($judged | ForEach-Object {
                [pscustomobject]@{ Id = $_.Id; Name = $_.Name; Kind = $_.RuleKind; Enabled = $_.Enabled; Counted = $_.Counted; Reason = $_.Reason; Query = $_.Query; Threshold = $_.Threshold; Window = $_.Window; Incident = $_.Incident
                    ActionGroups = @($_.Groups | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $_.Enabled; Receivers = $_.Receivers } }) }
            })
        }
        $facts = [ordered]@{ Workspace = $workspaceName }
        $closedNote = Format-CAInvUnreadWorkspaceNote -Window $window
        if ($closedNote) { $facts['Workspace not read'] = $closedNote }
        if ($unread.Count -gt 0) { $facts['Not read'] = $unread -join ' ' }
        if ($absent.Count -gt 0) { $facts['Not found'] = $absent -join ', ' }
        $missing = @($accountRows | Where-Object { $_.Result -eq 'No alert found' }).Count

        $absentStep = 'Correct the configured emergency accounts under **Not found** in `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId`, and run the test again.'
        if ($missing -eq 0 -and $absent.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $absent.Count 'configured emergency account') $(if ($absent.Count -eq 1) { 'does' } else { 'do' }) not exist in this tenant. The others have an alert rule." -Table $accountRows -PolicyTable $ruleRows -Fact $facts -Evidence $raw -Fix (Format-CAInvFix -Goal 'name every emergency account in the settings.' -Steps @($absentStep))
        }
        if ($missing -eq 0) {
            # A source that could not be read can only hold more rules, so it changes nothing here.
            return Complete-CAInvTest -Passed $true -Summary 'An alert goes off when any of the emergency accounts signs in.' -Table $accountRows -PolicyTable $ruleRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }

        $summary = if ($judged.Count -eq 0 -and $unread.Count -eq 0 -and -not $closedNote) { 'No alert rule in Azure Monitor or Microsoft Sentinel names an emergency account. The alert can be in another tool.' } else { "$missing of $(Format-CAInvCount $accounts.Count 'emergency account') $(if ($missing -eq 1) { 'has' } else { 'have' }) no alert rule that this check can prove." }
        # A rule that names an account but does not count is repaired by name; an account that no rule names gets the steps of Learn.
        $repairs = @($judged | Where-Object { -not $_.Counted -and @($_.Accounts | Where-Object { -not $covered.ContainsKey($_) }).Count -gt 0 })
        $namedIds = @($judged | ForEach-Object { $_.Accounts })
        $unnamed = @($accounts | Where-Object { -not $covered.ContainsKey([string]$_.id) -and ([string]$_.id) -notin $namedIds })
        $steps = [System.Collections.Generic.List[string]]::new()
        if ($absent.Count -gt 0) { $steps.Add($absentStep) }
        if ($repairs.Count -gt 0) {
            $reasons = @($repairs | ForEach-Object { $_.Reason } | Select-Object -Unique)
            $steps.Add("Open the alert rule $(Format-CAInvFixName @($repairs | ForEach-Object { $_.Name })) and repair this: $($reasons -join '; ').")
        }
        if ($unnamed.Count -gt 0) { foreach ($step in Get-Emergency10AlertStep @($unnamed | ForEach-Object { [string]$_.id })) { $steps.Add($step) } }
        $steps.Add($confirmStep)
        $fix = Format-CAInvFix -Goal 'make every emergency account raise an alert that this check can prove.' -Steps $steps -Link $link
        $expected = 'Every emergency account is named in an alert rule that is on, reads the sign-in logs of the workspace, filters on the accounts only, goes off at the first sign-in, and reaches somebody.'
        Complete-CAInvTest -Investigate -Summary $summary -Table $accountRows -PolicyTable $ruleRows -Fact $facts -Expected $expected -Evidence $raw -Fix $fix
    }
    catch {
        $message = $_.Exception.Message
        $fix = if ($message -like 'None of the configured emergency accounts*') { Get-CAInvEmergencyCatchFix -Message $message -Permission 'User.Read.All' } else { Get-CAInvLogWindowFix -Message $message -Fallback $azureFix }
        Complete-CAInvTest -Investigate -Summary "Alert rules for emergency accounts could not be checked: $message" -Fix $fix
    }
}
