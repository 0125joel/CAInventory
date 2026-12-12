function Test-MpCAInvFoundation11 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-11',Title='Number of CA policies against the tenant limit',Product='entra',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access#minimize-the-number-of-conditional-access-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $rows = @($policies | ForEach-Object { Get-CAInvPolicyRow -Policy $_ } | Group-Object State | Sort-Object Name | ForEach-Object { [pscustomobject]@{ State = $_.Name; Policies = $_.Count } })
        $evidence = @($policies | Group-Object state | Select-Object Name,Count)
        $limit = 240
        # The warning margin is CAInventory's own judgment: 80 percent of Microsoft's limit, not a Microsoft number.
        $warning = [int]($limit * 0.8)
        $count = "You have $($policies.Count) of the maximum $limit Conditional Access policies; policies in every state count."
        $expected = "Fewer than $warning policies (80 percent of Microsoft's limit of $limit; this margin is CAInventory's own judgment), so there is room for what you still need to build. Remove policies you no longer use."
        if ($policies.Count -ge $limit) { return Complete-CAInvTest -Passed $false -Summary "$count No more policies fit." -Table $rows -Expected $expected -Evidence $evidence }
        if ($policies.Count -ge $warning) { return Complete-CAInvTest -Investigate -Summary "$count Room is running out: that is $warning or more, the 80 percent margin CAInventory warns at." -Table $rows -Expected $expected -Evidence $evidence }
        Complete-CAInvTest -Passed $true -Summary $count -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Policy count unavailable: $($_.Exception.Message)" }
}
