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
        $expected = 'Every enabled user is included, and not excluded, by a policy that is on, blocks authentication transfer on all resources and sets no risk, location, platform, client app or device filter condition. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow AuthenticationFlows -Singular 'blocks authentication transfer on all resources' -Plural 'block authentication transfer on all resources'
            return Complete-CAInvTest -Passed $false -Summary "Authentication transfer is not blocked at every sign-in. $($finding.Summary)$(Get-TransferFact)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($qualifying.Count -eq 0) {
            $enabled = @($transfer | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($transfer | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $targetVerb = if ($transfer.Count -eq 1) { 'targets' } else { 'target' }
            $status = if ($transfer.Count -eq 0) { 'No policy targets it.' }
            elseif ($enabled.Count -eq 0) { "$(Format-CAInvCount $transfer.Count 'policy' 'policies') $targetVerb it, but none is on ($($reportOnly.Count) in report-only, the rest off)." }
            else { "$(Format-CAInvCount $enabled.Count 'policy that is on' 'policies that are on') $targetVerb it, but none blocks it on all resources." }
            $rows = @($transfer | Sort-Object displayName | ForEach-Object { Get-FlowRow $_ })
            return Complete-CAInvTest -Passed $false -Summary "Authentication transfer is not blocked for all users on all resources. $status$(Get-TransferFact)" -Table $rows -Expected $expected -AffectedObjects $transfer -AffectedObjectType ConditionalAccess -Evidence $transfer
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow AuthenticationFlows
        if ($coverage.Verdict -ne 'Passed') {
            $coverage.Summary = "$($coverage.Summary)$(Get-TransferFact)"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Authentication transfer is not blocked for every user.' -Expected $expected -AffectedObjects $qualifying
        }
        Complete-CAInvTest -Passed $true -Summary "Authentication transfer is blocked for every user on all resources, through $(Format-CAInvCount $qualifying.Count 'policy' 'policies').$($coverage.Note)$(Get-CAInvExcludedApplicationNote -Policies $qualifying)$(Get-TransferFact)" -Table $(if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { Get-FlowRow $_ }) }) -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" }
}
