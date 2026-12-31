function Test-MpCAInvIdentity01 {
    [MaesterTest(Id='MP.CA.Inv.Identity-01',Title='User and group population',Product='entra',Feature='user-settings',Area='identity-lifecycle',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # E28: signInActivity needs Microsoft Entra ID P1 and AuditLog.Read.All, and a tenant without it refuses the whole read. This check does not use it.
        $users = @(Read-CAInvDirectoryUser)
        $groups = @(Read-CAInvGraph -Uri 'groups?$select=id,displayName' -ApiVersion v1.0)
        $synced = @($users | Where-Object { $_.onPremisesSyncEnabled -eq $true }).Count
        $population = [pscustomobject]@{
            Total=$users.Count; Members=@($users | Where-Object userType -eq Member).Count
            Guests=@($users | Where-Object userType -eq Guest).Count
            Synced=$synced; CloudOnly=($users.Count - $synced); Groups=$groups.Count
        }
        $rows = @(
            [pscustomobject]@{ Item = 'Users'; Count = $population.Total }
            [pscustomobject]@{ Item = 'Members'; Count = $population.Members }
            [pscustomobject]@{ Item = 'Guests'; Count = $population.Guests }
            [pscustomobject]@{ Item = 'Synced from on-premises'; Count = $population.Synced }
            [pscustomobject]@{ Item = 'Cloud-only'; Count = $population.CloudOnly }
            [pscustomobject]@{ Item = 'Groups'; Count = $population.Groups }
        )
        $evidence = @([pscustomobject]@{ counts = $population; first500Users = @($users | Select-Object -First 500); first500Groups = @($groups | Select-Object -First 500) })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $population.Total 'user') ($(Format-CAInvCount $population.Members 'member') and $(Format-CAInvCount $population.Guests 'guest')) and $(Format-CAInvCount $population.Groups 'group')." -Table $rows -Evidence $evidence -Fix 'Nothing to fix: this check only lists. Use the numbers to decide which groups of people your policies have to cover.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Population inventory unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'User.Read.All', 'Group.Read.All', 'AuditLog.Read.All') }
}
