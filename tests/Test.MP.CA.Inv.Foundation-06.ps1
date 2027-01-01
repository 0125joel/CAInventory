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
                $names = @($notOn | ForEach-Object displayName | Sort-Object)
                $fix = Format-CAInvFix -Goal "switch on $(Format-CAInvFixName $names)." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    'Set a policy that is off to **Report-only** first.'
                    'Look at **Policy impact** to see whose sign-ins it would block.'
                    'Set the policy to **On**.'
                ) -WatchOut 'Exclude your emergency accounts before you switch a policy on: it can lock them out.'
                return Complete-CAInvTest -Passed $false -Summary "$($notOn.Count) of $(Format-CAInvCount $policies.Count 'policy' 'policies') in your target set $(if ($notOn.Count -eq 1) { 'is' } else { 'are' }) not on." -Table $first -Fact ([ordered]@{ 'Policy states' = "$on on, $reportOnly in report-only and $off off." }) -MaxRows 60 -Expected 'Every policy in your target set is on.' -AffectedObjects $notOn -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix $fix
            }
            # An empty set turns into Failed afterwards, so it needs a fix of its own.
            $passFix = if ($policies.Count -eq 0) { Get-CAInvSettingFix -Name 'CAInventory.TargetPolicyInclude' -Example '["CA*"]' -Goal 'let your target set match the policies you mean. A too broad `CAInventory.TargetPolicyExclude` also empties it.' } else { 'Nothing to fix.' }
            return Complete-CAInvTest -Passed $true -Summary "Every one of the $(Format-CAInvCount $policies.Count 'policy' 'policies') in your target set is on." -Table $rows -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix $passFix
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "You have $(Format-CAInvCount $policies.Count 'Conditional Access policy' 'Conditional Access policies'): $on on, $reportOnly in report-only and $off off." -Table $rows -MaxRows 60 -AffectedObjects $policies -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix: this check only lists. To judge whether a set of policies is on, set `CAInventory.TargetPolicyInclude`.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA policy inventory unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
