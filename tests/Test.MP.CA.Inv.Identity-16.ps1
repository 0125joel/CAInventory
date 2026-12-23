function Test-MpCAInvIdentity16 {
    [MaesterTest(Id='MP.CA.Inv.Identity-16',Title='Guest access restriction level',Product='entra',Feature='external-identities',Area='external-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre=('T1087.004','T1069.003'),Control=('cis-m365:5.1.6.2','cisa-scuba:MS.AAD.8.1'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/users/users-restrict-guest-permissions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All'
    $link = [ordered]@{ 'Configure external collaboration settings' = 'https://learn.microsoft.com/en-us/entra/external-id/external-collaboration-settings-configure' }
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Your tenant has no guests, so the guest access level does not apply.' -Evidence ([pscustomobject]@{ guestCount = 0 }) -Fix 'Nothing to fix: there is no guest to judge.' }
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
        $expected = 'Guest user access is Restricted, the most restrictive level (Microsoft Zero Trust Assessment, test 21792).'
        $facts = [ordered]@{ Guests = "$(Format-CAInvCount $guests.Count 'guest') in the tenant." }
        $fix = Format-CAInvFix -Goal 'let guests see only their own directory objects.' -Steps @(
            'Go to **Entra ID** > **External Identities** > **External collaboration settings**.'
            'Under **Guest user access**, select the value in the table and save.'
            'Test the apps that guests use to find people, then run the test again.'
        ) -Settings ([ordered]@{ 'Guest user access' = 'Guest user access is restricted to properties and memberships of their own directory objects (most restrictive)' }) -WatchOut 'Guests can then no longer look up other people, groups or group members. Tell the teams that work with guests.' -Link $link
        # CIS 5.1.6.2 also accepts Limited; Microsoft's Zero Trust Assessment comes first and accepts only Restricted.
        switch ($roleId) {
            'a0b1b346-4d3e-4e8b-98f8-753987be4970' {
                return Complete-CAInvTest -Passed $false -Summary 'Guests have the same access to your directory as members.' -Table $rows -Fact $facts -Expected $expected -Evidence $policies -Fix $fix
            }
            '10dae51f-b6af-4016-8d66-8c2a99b929b3' {
                return Complete-CAInvTest -Passed $false -Summary 'Guests are not set to the most restricted access level, so they can see more of your directory than they need.' -Table $rows -Fact $facts -Expected $expected -Evidence $policies -Fix $fix
            }
            '2af84b1e-32c8-42b7-82bc-daa82404023b' {
                return Complete-CAInvTest -Passed $true -Summary 'Guests have the most restricted access to your directory.' -Table $rows -Fact $facts -Evidence $policies -Fix 'Nothing to fix.'
            }
        }
        Complete-CAInvTest -Skipped -SkipReason 'Guest access level not recognized' -Summary 'The guest access level is a value that this check does not know, so it cannot be judged.' -Table $rows -Fact $facts -Evidence $policies -Fix 'Nothing to fix from this result. Look at **Guest user access** under **Entra ID** > **External Identities** > **External collaboration settings**.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest restriction data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
