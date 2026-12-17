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
        $expected = 'Every dynamic group has membership processing set to On. Resume processing on the group, or replace the group.'
        if ($gaps.Count -gt 0) {
            $rows = @($gaps | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'dynamic group') $(if ($gaps.Count -eq 1) { 'is' } else { 'are' }) not processing $(if ($gaps.Count -eq 1) { 'its' } else { 'their' }) membership rule, so membership may be out of date." -Table $rows -Expected $expected -AffectedObjects $gaps -AffectedObjectType Groups -Evidence $gaps
        }
        if ($unknown.Count -gt 0) {
            $rows = @($unknown | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = 'Not reported' } })
            return Complete-CAInvTest -Skipped -SkipReason 'Processing state not returned' -Summary "$(Format-CAInvCount $unknown.Count 'dynamic group') did not report a processing state, so it is not known whether membership is up to date." -Table $rows -AffectedObjects $unknown -AffectedObjectType Groups -Evidence $unknown
        }
        $rows = @($dynamic | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Group = $_.displayName; 'Processing state' = $_.membershipRuleProcessingState } })
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $dynamic.Count 'dynamic group') $(if ($dynamic.Count -eq 1) { 'is' } else { 'are' }) processing $(if ($dynamic.Count -eq 1) { 'its' } else { 'their' }) membership rule." -Table $rows -Evidence @($dynamic | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; membershipRuleProcessingState = $_.membershipRuleProcessingState } })
    }
    catch { Complete-CAInvTest -Investigate -Summary "Dynamic-group data unavailable: $($_.Exception.Message)" }
}
