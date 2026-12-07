function Test-MpCAInvFoundation06 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-06',Title='CA policy status recorded',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Info',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $rows = @($policies | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        $on = @($rows | Where-Object State -eq 'On').Count
        $reportOnly = @($rows | Where-Object State -eq 'Report-only').Count
        $off = @($rows | Where-Object State -eq 'Off').Count
        Complete-CAInvTest -Passed $true -Summary "You have $(Format-CAInvCount $policies.Count 'Conditional Access policy' 'Conditional Access policies'): $on on, $reportOnly in report-only and $off off. Only policies that are on protect sign-ins." -Table $rows -MaxRows 60 -AffectedObjects $policies -AffectedObjectType ConditionalAccess -Evidence $policies
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA policy inventory unavailable: $($_.Exception.Message)" }
}
