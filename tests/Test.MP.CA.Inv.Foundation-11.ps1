function Test-MpCAInvFoundation11 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-11',Title='Number of CA policies against the tenant limit',Product='entra',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access#minimize-the-number-of-conditional-access-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $rows = @($policies | ForEach-Object { Get-CAInvPolicyRow -Policy $_ } | Group-Object State | Sort-Object Name | ForEach-Object { [pscustomobject]@{ State = $_.Name; Policies = $_.Count } })
        $limit = 240
        # The warning margin is CAInventory's own judgment: 80 percent of Microsoft's limit, not a Microsoft number.
        $warning = [int]($limit * 0.8)
        $evidence = @([pscustomobject]@{ limit = $limit; byState = @($policies | Group-Object state | Select-Object Name,Count); policies = @(Get-CAInvPolicyEvidence $policies) })
        $count = "$($policies.Count) of the maximum $limit Conditional Access policies are used; every state counts."
        $expected = "Fewer than $limit policies (Microsoft's limit), so that new policies still fit."
        if ($policies.Count -ge $limit) {
            $fix = Format-CAInvFix -Goal "bring the number of policies below $limit." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies**.'
                'Delete policies that are off and no longer needed, and old Report-only tests.'
                'Combine policies that have the same conditions and controls and differ only in users or apps.'
            ) -WatchOut 'You can restore a deleted policy under **Deleted policies** for 30 days only. Export it first if you want to keep the settings.' -Link ([ordered]@{ 'Minimize the number of Conditional Access policies' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access#minimize-the-number-of-conditional-access-policies' })
            return Complete-CAInvTest -Passed $false -Summary "$count No more policies fit." -Table $rows -Expected $expected -Evidence $evidence -Fix $fix
        }
        if ($policies.Count -ge $warning) {
            return Complete-CAInvTest -Passed $true -Summary "$count Room is running out." -Table $rows -Fact ([ordered]@{ 'Room left' = "$(Format-CAInvCount ($limit - $policies.Count) 'policy' 'policies'). CAInventory warns from $warning, 80 percent of the limit; this margin is its own judgment." }) -Evidence $evidence -Fix 'Nothing is broken yet. To keep room, merge policies that do the same, or delete policies that nobody uses.'
        }
        Complete-CAInvTest -Passed $true -Summary $count -Table $rows -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Policy count unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
