function Test-MpCAInvCondition07 {
    [MaesterTest(Id='MP.CA.Inv.Condition-07',Title='Authentication flows',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1528',Control='cis-m365:5.2.2.12',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows',Author='0125joel')]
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
        $deviceCode = @($policies | Where-Object { (Get-TransferMethod $_) -contains 'deviceCodeFlow' })
        # Which users a policy targets does not matter: every enabled user must end up blocked.
        $blockingAny = @($deviceCode | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and (Test-CAInvPolicyBlocks $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        # Authentication flows are the point of this check; any other condition limits the policy to part of the
        # sign-ins, so such a policy does not count.
        $qualifying = @($blockingAny | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0 })
        $narrowed = @($blockingAny | Where-Object { $_ -notin $qualifying })
        $expected = 'Every enabled user is included, and not excluded, by a policy that is on, blocks device code flow on all resources and sets no risk, location, platform, client app or device filter condition. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow AuthenticationFlows -Singular 'blocks device code flow on all resources' -Plural 'block device code flow on all resources'
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($qualifying.Count -eq 0) {
            $enabled = @($deviceCode | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($deviceCode | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $targetVerb = if ($deviceCode.Count -eq 1) { 'targets' } else { 'target' }
            $status = if ($deviceCode.Count -eq 0) { 'No policy targets it, so users can still be phished with a device code.' }
            elseif ($enabled.Count -eq 0) { "$(Format-CAInvCount $deviceCode.Count 'policy' 'policies') $targetVerb it, but none is on ($($reportOnly.Count) in report-only, the rest off)." }
            else { "$(Format-CAInvCount $enabled.Count 'policy that is on' 'policies that are on') $targetVerb it, but none blocks it on all resources." }
            $rows = @($deviceCode | Sort-Object displayName | ForEach-Object { Get-FlowRow $_ })
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked for all users on all resources. $status" -Table $rows -Expected $expected -AffectedObjects $deviceCode -AffectedObjectType ConditionalAccess -Evidence $deviceCode
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow AuthenticationFlows
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Device code flow is not blocked for every user.' -Expected $expected -AffectedObjects $qualifying
        }
        $transfer = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and (Test-CAInvPolicyBlocks $_) -and (Get-TransferMethod $_) -contains 'authenticationTransfer' })
        $transferNote = if ($transfer.Count -gt 0) { "$(Format-CAInvCount $transfer.Count 'policy' 'policies') also $(if ($transfer.Count -eq 1) { 'blocks' } else { 'block' }) authentication transfer." } else { 'Authentication transfer is not blocked, which is fine unless you want to stop users moving a session to a mobile device.' }
        Complete-CAInvTest -Passed $true -Summary "Device code flow is blocked for every user on all resources, through $(Format-CAInvCount $qualifying.Count 'policy' 'policies'). $transferNote$($coverage.Note)$(Get-CAInvExcludedApplicationNote -Policies $qualifying -IgnoreApplication '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9')" -Table $(if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { Get-FlowRow $_ }) }) -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" }
}
