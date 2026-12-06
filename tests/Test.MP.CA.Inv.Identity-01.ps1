function Test-MpCAInvIdentity01 {
    [MaesterTest(Id='MP.CA.Inv.Identity-01',Title='User and group population',Product='entra',Feature='user-settings',Area='identity-lifecycle',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvIdentityUser)
        $groups = @(Read-CAInvGraph -Uri 'groups?$select=id,displayName' -ApiVersion v1.0)
        $synced = @($users | Where-Object { $_.onPremisesSyncEnabled -eq $true }).Count
        $population = [pscustomobject]@{
            Total=$users.Count; Members=@($users | Where-Object userType -eq Member).Count
            Guests=@($users | Where-Object userType -eq Guest).Count
            Synced=$synced; CloudOnly=($users.Count - $synced); Groups=$groups.Count
        }
        Complete-CAInvTest -Passed $true -Summary 'User and group populations inventoried only; no security or account-purpose assurance is implied.' -Evidence $population
    }
    catch { Complete-CAInvTest -Investigate -Summary "Population inventory unavailable: $($_.Exception.Message)" }
}
