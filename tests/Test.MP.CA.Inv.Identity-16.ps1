function Test-MpCAInvIdentity16 {
    [MaesterTest(Id='MP.CA.Inv.Identity-16',Title='Guest access restriction level',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre=('T1087.004','T1069.003'),Control=('cis-m365:5.1.6.2','cisa-scuba:MS.AAD.8.1'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/users/users-restrict-guest-permissions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Your tenant has no guests, so the guest access level does not apply.' }
        $policies = @(Read-CAInvGraph -Uri 'policies/authorizationPolicy' -ApiVersion v1.0)
        if ($policies.Count -ne 1 -or -not $policies[0].guestUserRoleId) { throw 'Guest role restriction identifier unavailable.' }
        $roleId = [string]$policies[0].guestUserRoleId
        $level = switch ($roleId) {
            '2af84b1e-32c8-42b7-82bc-daa82404023b' { 'Restricted: guests see only their own properties and memberships' }
            '10dae51f-b6af-4016-8d66-8c2a99b929b3' { 'Limited: guests see limited properties of other users and groups' }
            'a0b1b346-4d3e-4e8b-98f8-753987be4970' { 'Same as members: guests see as much as members do' }
            default { $roleId }
        }
        $rows = @([pscustomobject]@{ Setting = 'Guest user access'; Value = $level })
        $expected = 'Guest user access is Restricted (Microsoft Zero Trust Assessment, test 21792). Change it under External Identities, External collaboration settings.'
        # CIS 5.1.6.2 also accepts Limited; Microsoft's Zero Trust Assessment comes first and accepts only Restricted.
        switch ($roleId) {
            'a0b1b346-4d3e-4e8b-98f8-753987be4970' {
                return Complete-CAInvTest -Passed $false -Summary 'Guests have the same access to your directory as members.' -Table $rows -Expected $expected -Evidence $policies
            }
            '10dae51f-b6af-4016-8d66-8c2a99b929b3' {
                return Complete-CAInvTest -Passed $false -Summary 'Guests are not set to the most restricted access level, so they can see more of your directory than they need.' -Table $rows -Expected $expected -Evidence $policies
            }
            '2af84b1e-32c8-42b7-82bc-daa82404023b' {
                return Complete-CAInvTest -Passed $true -Summary 'Guests have the most restricted access to your directory.' -Table $rows -Evidence $policies
            }
        }
        Complete-CAInvTest -Skipped -SkipReason 'Guest access level not recognized' -Summary "The guest user role id $roleId is not one this check knows, so the guest access level cannot be judged." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest restriction data unavailable: $($_.Exception.Message)" }
}
