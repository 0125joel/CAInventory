function Test-MpCaiIdentity07 {
    [MaesterTest(Id='MP.CAI.Identity-07',Title='Dynamic group with a processing error',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $groups = @(Read-CaiGraph -Uri 'groups?$select=id,displayName,membershipRule,membershipRuleProcessingState' -ApiVersion v1.0)
        $dynamic = @($groups | Where-Object { $_.membershipRule })
        if ($dynamic.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No groups with a dynamic membership rule were returned.' }
        $unknown = @($dynamic | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.membershipRuleProcessingState) })
        $gaps = @($dynamic | Where-Object { $_.membershipRuleProcessingState -and $_.membershipRuleProcessingState -ne 'On' })
        if ($gaps.Count -gt 0) { return Complete-CaiTest -Passed $false -Summary 'Dynamic group processing is not On; membership may be stale.' -Evidence $gaps }
        if ($unknown.Count -gt 0) { return Complete-CaiTest -Investigate -Summary 'Some dynamic groups have no processing state; no complete verdict is possible.' -Evidence $unknown }
        Complete-CaiTest -Passed $true -Summary 'Every group with a dynamic rule reports processing state On.' -Evidence $dynamic
    }
    catch { Complete-CaiTest -Investigate -Summary "Dynamic-group data unavailable: $($_.Exception.Message)" }
}
