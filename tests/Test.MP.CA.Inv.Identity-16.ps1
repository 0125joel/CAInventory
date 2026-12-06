function Test-MpCAInvIdentity16 {
    [MaesterTest(Id='MP.CA.Inv.Identity-16',Title='Guest access restriction level',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre=('T1087.004','T1069.003'),Control=('cis-m365:5.1.6.2','cisa-scuba:MS.AAD.8.1'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/users/users-restrict-guest-permissions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'The successfully read user population has no guests; guest restriction level is not applicable.' }
        $policies = @(Read-CAInvGraph -Uri 'policies/authorizationPolicy' -ApiVersion v1.0)
        if ($policies.Count -ne 1 -or -not $policies[0].guestUserRoleId) { throw 'Guest role restriction identifier unavailable.' }
        if ($policies[0].guestUserRoleId -ne '2af84b1e-32c8-42b7-82bc-daa82404023b') {
            return Complete-CAInvTest -Investigate -Summary 'Guest access is not set to the most restricted guest role. Confirm that additional directory visibility is intentional.' -Evidence $policies
        }
        Complete-CAInvTest -Passed $true -Summary 'Authorization policy uses the most restricted guest role identifier.' -Evidence $policies
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest restriction data unavailable: $($_.Exception.Message)" }
}
