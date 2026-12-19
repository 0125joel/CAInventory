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
        $target = Get-CAInvTargetPolicySetting
        if (($target.Include.Count + $target.Exclude.Count) -gt 0) {
            # The other checks judge the design of the target set; this one says whether it protects anyone yet.
            $notOn = @($policies | Where-Object { [string](Get-CAInvProperty $_ 'state' '') -ne 'enabled' })
            if ($notOn.Count -gt 0) {
                $first = @($rows | Sort-Object @{ Expression = { $_.State -eq 'On' } }, Policy)
                return Complete-CAInvTest -Passed $false -Summary "$($notOn.Count) of $(Format-CAInvCount $policies.Count 'policy' 'policies') in your target set $(if ($notOn.Count -eq 1) { 'is' } else { 'are' }) not on: $on on, $reportOnly in report-only and $off off. Only policies that are on protect sign-ins." -Table $first -MaxRows 60 -Expected 'Every policy in your target set is on.' -AffectedObjects $notOn -AffectedObjectType ConditionalAccess -Evidence $policies
            }
            return Complete-CAInvTest -Passed $true -Summary "Every one of the $(Format-CAInvCount $policies.Count 'policy' 'policies') in your target set is on." -Table $rows
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "You have $(Format-CAInvCount $policies.Count 'Conditional Access policy' 'Conditional Access policies'): $on on, $reportOnly in report-only and $off off. Only policies that are on protect sign-ins." -Table $rows -MaxRows 60 -AffectedObjects $policies -AffectedObjectType ConditionalAccess -Evidence $policies
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA policy inventory unavailable: $($_.Exception.Message)" }
}
