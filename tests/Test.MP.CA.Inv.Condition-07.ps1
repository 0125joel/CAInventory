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
        $deviceCode = @($policies | Where-Object { (Get-TransferMethod $_) -contains 'deviceCodeFlow' })
        $blocking = @($deviceCode | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyBlocks $_) -and
            @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        if ($blocking.Count -eq 0) {
            $enabled = @($deviceCode | Where-Object { Test-CAInvPolicyEnabled $_ })
            $reportOnly = @($deviceCode | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
            $status = if ($deviceCode.Count -eq 0) { 'no policy targets device code flow, so it is unrestricted' }
            elseif ($enabled.Count -eq 0) { "device code flow is not enforced: $($reportOnly.Count) of $($deviceCode.Count) policies are report-only, the rest disabled" }
            else { "$($enabled.Count) enabled policies target device code flow, but none blocks it for all users on all resources (scoped narrowly or not a block)" }
            return Complete-CAInvTest -Passed $false -Summary "Device code flow is not blocked for all users on all resources: $status." -Evidence $deviceCode
        }
        $transfer = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyBlocks $_) -and (Get-TransferMethod $_) -contains 'authenticationTransfer' })
        $transferNote = if ($transfer.Count -gt 0) { "$($transfer.Count) enabled policies also block authentication transfer." } else { 'Authentication transfer is not blocked (Microsoft recommends that only where you do not want transfer to mobile devices).' }
        Complete-CAInvTest -Passed $true -Summary "$($blocking.Count) enabled policies block device code flow for all users on all resources. $transferNote Other conditions, exclusions (such as emergency accounts) and the Device Registration Service exemption are not evaluated." -Evidence $blocking
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" }
}
