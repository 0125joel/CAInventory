function Test-MpCAInvCondition13 {
    [MaesterTest(Id='MP.CA.Inv.Condition-13',Title='Authentication transfer blocked',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1550.001',Control='cis-m365:5.2.2.17',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-transfer',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # transferMethods is a flags enum: Graph returns one string such as 'deviceCodeFlow,authenticationTransfer'.
        function Get-TransferMethod($Policy) {
            @(@(Get-CAInvProperty $Policy 'conditions.authenticationFlows.transferMethods' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
        }
        function Get-FlowRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            [pscustomobject]@{
                Policy    = $row.Policy
                State     = $row.State
                Users     = if (@(Get-CAInvProperty $Policy 'conditions.users.includeUsers' @()) -contains 'All') { 'All users' } else { 'Selected users' }
                Resources = if (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application 'All') { 'All resources' } else { 'Selected resources' }
                Action    = if (Test-CAInvPolicyBlocks $Policy) { 'Blocks' } else { 'Does not block' }
            }
        }
        # An extra fact next to the verdict; nothing is added when the sign-in logs cannot be read.
        function Get-TransferFact {
            $fact = Get-CAInvSignInFact -Query 'SigninLogs | where TimeGenerated > ago({days}d) | where OriginalTransferMethod == "authenticationTransfer" | summarize SignIns = count(), Users = dcount(UserId)'
            if (-not $fact.Read -or $fact.Rows.Count -eq 0) { return '' }
            $signIns = [int]$fact.Rows[0].SignIns
            if ($signIns -eq 0) { return " Authentication transfer was not used in the last $($fact.Days) days." }
            " In the last $($fact.Days) days authentication transfer was used in $(Format-CAInvCount $signIns 'sign-in') by $(Format-CAInvCount ([int]$fact.Rows[0].Users) 'user')."
        }
        $transfer = @($policies | Where-Object { (Get-TransferMethod $_) -contains 'authenticationTransfer' })
        # Which users a policy targets does not matter: every enabled user must end up blocked.
        $blockingAny = @($transfer | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and (Test-CAInvPolicyBlocks $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        # Authentication flows are the point of this check; any other condition limits the policy to part of the
        # sign-ins, so such a policy does not count.
        $qualifying = @($blockingAny | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0 })
        $narrowed = @($blockingAny | Where-Object { $_ -notin $qualifying })
        # Microsoft Learn: block it "unless you have a documented business need". That need is a decision of the organization.
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Condition-13'
        $acceptedAll = $accepted.Names.Contains('All users')
        $acceptedAllText = 'you accepted that for all users in CAInventory.AcceptedFindings, as a documented business need.'
        $expected = 'Every enabled user is included, and not excluded, by a policy that is on, blocks authentication transfer on all resources and sets no risk, location, platform, client app or device filter condition. Only configured emergency accounts and Directory Synchronization Accounts may be left out. To accept a documented business need, add ''MP.CA.Inv.Condition-13|All users=yyyy-MM-dd'' to CAInventory.AcceptedFindings, or name a user or an excluded group instead of All users.'
        if ($qualifying.Count -eq 0 -and $acceptedAll) {
            return Complete-CAInvTest -Passed $true -Summary "Authentication transfer is not blocked for all users on all resources, and $acceptedAllText$($accepted.Note)$(Get-TransferFact)" -Table @($transfer | Sort-Object displayName | ForEach-Object { Get-FlowRow $_ }) -AffectedObjects $transfer -AffectedObjectType ConditionalAccess -Evidence $transfer
        }
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow AuthenticationFlows -Singular 'blocks authentication transfer on all resources' -Plural 'block authentication transfer on all resources'
            return Complete-CAInvTest -Passed $false -Summary "Authentication transfer is not blocked at every sign-in. $($finding.Summary)$($accepted.Note)$(Get-TransferFact)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($qualifying.Count -eq 0) {
            $enabled = @($transfer | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($transfer | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $targetVerb = if ($transfer.Count -eq 1) { 'targets' } else { 'target' }
            $status = if ($transfer.Count -eq 0) { 'No policy targets it.' }
            elseif ($enabled.Count -eq 0) { "$(Format-CAInvCount $transfer.Count 'policy' 'policies') $targetVerb it, but none is on ($($reportOnly.Count) in report-only, the rest off)." }
            else { "$(Format-CAInvCount $enabled.Count 'policy that is on' 'policies that are on') $targetVerb it, but none blocks it on all resources." }
            $rows = @($transfer | Sort-Object displayName | ForEach-Object { Get-FlowRow $_ })
            return Complete-CAInvTest -Passed $false -Summary "Authentication transfer is not blocked for all users on all resources. $status$($accepted.Note)$(Get-TransferFact)" -Table $rows -Expected $expected -AffectedObjects $transfer -AffectedObjectType ConditionalAccess -Evidence $transfer
        }
        $users = @(Get-CAInvCoverageUser)
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $users -Narrowed $narrowed -Allow AuthenticationFlows
        $acceptedNote = ''
        $acceptedRows = @()
        if ($coverage.Verdict -ne 'Passed' -and $coverage.Total -gt 0 -and $accepted.Names.Count -gt 0) {
            if ($acceptedAll) {
                return Complete-CAInvTest -Passed $true -Summary "Authentication transfer is not proven to be blocked for every user, and $acceptedAllText $($coverage.Summary)$($accepted.Note)$(Get-TransferFact)" -Table $coverage.Rows -MaxRows 60 -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $coverage.Evidence
            }
            # A group counts only when a counted policy excludes it: then its members are the accepted exception.
            $groupIds = @($qualifying | ForEach-Object { Get-CAInvProperty $_ 'conditions.users.excludeGroups' @() } | Where-Object { $_ } | Select-Object -Unique)
            $groupNames = if ($groupIds.Count -gt 0) { Resolve-CAInvName -Id $groupIds } else { @{} }
            $groups = @($groupIds | Where-Object { $accepted.Names.Contains([string]$_) -or ($groupNames[$_] -and $accepted.Names.Contains([string]$groupNames[$_])) })
            $why = @{}
            foreach ($item in $coverage.Uncovered) {
                $name = @($item.Id, [string]$item.User.userPrincipalName | Where-Object { $_ -and $accepted.Names.Contains($_) })
                $group = @($item.Exclusions | Where-Object { $_.Via -eq 'group' -and $_.Id -in $groups })
                if ($name.Count -gt 0) { $why[$item.Id] = 'The user is accepted in CAInventory.AcceptedFindings' }
                elseif ($group.Count -gt 0) { $why[$item.Id] = "Group $(if ($groupNames[$group[0].Id]) { $groupNames[$group[0].Id] } else { $group[0].Id }) is accepted in CAInventory.AcceptedFindings" }
            }
            if ($why.Count -gt 0) {
                $acceptedRows = @($coverage.Uncovered | Where-Object { $why.ContainsKey($_.Id) } | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ User = Format-CAInvUserName $_.User; Result = 'Accepted'; Why = $why[$_.Id] } })
                $acceptedNote = " $(Format-CAInvCount $why.Count 'user') without the block $(if ($why.Count -eq 1) { 'is' } else { 'are' }) accepted in CAInventory.AcceptedFindings."
                $rest = @($users | Where-Object { -not $why.ContainsKey([string]$_.id) })
                if ($rest.Count -eq 0) {
                    return Complete-CAInvTest -Passed $true -Summary "Authentication transfer is not blocked for any user, and you accepted each of them in CAInventory.AcceptedFindings.$($accepted.Note)$(Get-TransferFact)" -Table $acceptedRows -MaxRows 60 -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $coverage.Evidence
                }
                $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $rest -Narrowed $narrowed -Allow AuthenticationFlows
                $coverage.Rows = @($coverage.Rows) + $acceptedRows
            }
        }
        if ($coverage.Verdict -ne 'Passed') {
            $coverage.Summary = "$($coverage.Summary)$acceptedNote$($accepted.Note)$(Get-TransferFact)"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Authentication transfer is not blocked for every user.' -Expected $expected -AffectedObjects $qualifying
        }
        Complete-CAInvTest -Passed $true -Summary "Authentication transfer is blocked for every $(if ($acceptedNote) { 'other ' })user on all resources, through $(Format-CAInvCount $qualifying.Count 'policy' 'policies').$($coverage.Note)$acceptedNote$($accepted.Note)$(Get-CAInvExcludedApplicationNote -Policies $qualifying)$(Get-TransferFact)" -Table $(if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { Get-FlowRow $_ }) }) -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether authentication transfer is blocked could not be checked: $($_.Exception.Message)" }
}
