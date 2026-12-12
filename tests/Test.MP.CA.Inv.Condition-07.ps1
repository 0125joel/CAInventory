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
        # Any user target qualifies as compensation for an exclusion; only an all-users policy counts as coverage.
        $blockingAny = @($deviceCode | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and (Test-CAInvPolicyBlocks $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        # Authentication flows are the point of this check; any other condition limits the policy to part of the
        # sign-ins, so such a policy neither covers nor compensates.
        $qualifying = @($blockingAny | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow AuthenticationFlows).Count -eq 0 })
        $blocking = @($qualifying | Where-Object { @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' })
        $narrowed = @($blockingAny | Where-Object { $_ -notin $qualifying -and @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' })
        if ($blocking.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow AuthenticationFlows -Singular 'blocks device code flow for all users on all resources' -Plural 'block device code flow for all users on all resources'
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected 'A policy that is on blocks device code flow for all users on all resources and sets no risk, location, platform, client app or device filter condition. Exclude only your emergency accounts.' -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($blocking.Count -eq 0) {
            $enabled = @($deviceCode | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($deviceCode | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $targetVerb = if ($deviceCode.Count -eq 1) { 'targets' } else { 'target' }
            $status = if ($deviceCode.Count -eq 0) { 'No policy targets it, so users can still be phished with a device code.' }
            elseif ($enabled.Count -eq 0) { "$(Format-CAInvCount $deviceCode.Count 'policy' 'policies') $targetVerb it, but none is on ($($reportOnly.Count) in report-only, the rest off)." }
            else { "$(Format-CAInvCount $enabled.Count 'policy that is on' 'policies that are on') $targetVerb it, but none blocks it for all users on all resources." }
            $rows = @($deviceCode | Sort-Object displayName | ForEach-Object { Get-FlowRow $_ })
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked for all users on all resources. $status" -Table $rows -Expected 'A policy that is on blocks device code flow for all users on all resources. Exclude only your emergency accounts.' -AffectedObjects $deviceCode -AffectedObjectType ConditionalAccess -Evidence $deviceCode
        }
        $exclusions = Get-CAInvExclusionCoverage -Policies $qualifying
        if ($exclusions.Verdict -ne 'Passed') {
            return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Device code flow is not blocked for every user.' -AffectedObjects $blocking
        }
        $transfer = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_ -IgnoreAuthenticationFlows) -and (Test-CAInvPolicyBlocks $_) -and (Get-TransferMethod $_) -contains 'authenticationTransfer' })
        $transferNote = if ($transfer.Count -gt 0) { "$(Format-CAInvCount $transfer.Count 'policy' 'policies') also $(if ($transfer.Count -eq 1) { 'blocks' } else { 'block' }) authentication transfer." } else { 'Authentication transfer is not blocked, which is fine unless you want to stop users moving a session to a mobile device.' }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $blocking.Count 'policy' 'policies') $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) device code flow for all users on all resources. $transferNote$($exclusions.Note)" -Table $(if ($exclusions.Rows.Count -gt 0) { $exclusions.Rows } else { @($blocking | ForEach-Object { Get-FlowRow $_ }) }) -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" }
}
