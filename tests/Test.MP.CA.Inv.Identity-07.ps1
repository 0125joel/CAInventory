function Test-MpCAInvIdentity07 {
    [MaesterTest(Id='MP.CA.Inv.Identity-07',Title='Dynamic group with a processing error',Product='entra',Feature='groups',Area='identity-lifecycle',ResourceType='Group',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $groups = @(Read-CAInvGraph -Uri 'groups?$select=id,displayName,membershipRule,membershipRuleProcessingState' -ApiVersion v1.0)
        $dynamic = @($groups | Where-Object { $_.membershipRule })
        if ($dynamic.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No groups with a dynamic membership rule were returned.' }
        $unknown = @($dynamic | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.membershipRuleProcessingState) })
        $gaps = @($dynamic | Where-Object { $_.membershipRuleProcessingState -and $_.membershipRuleProcessingState -ne 'On' })
        if ($gaps.Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary 'Dynamic group processing is not On; membership may be stale.' -Evidence $gaps }
        if ($unknown.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary 'Some dynamic groups have no processing state; no complete verdict is possible.' -Evidence $unknown }
        Complete-CAInvTest -Passed $true -Summary 'Every group with a dynamic rule reports processing state On.' -Evidence $dynamic
    }
    catch { Complete-CAInvTest -Investigate -Summary "Dynamic-group data unavailable: $($_.Exception.Message)" }
}
