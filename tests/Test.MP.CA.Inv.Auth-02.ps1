function Test-MpCAInvAuth02 {
    [MaesterTest(Id='MP.CA.Inv.Auth-02',Title='Authentication methods policy migration status',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cisa-scuba:MS.AAD.3.4',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $state = [string](Get-CAInvProperty $policy[0] 'policyMigrationState' '')
        $expected = 'The migration state is Migration Complete.'
        $stateText = switch ($state.Trim().ToLowerInvariant()) { 'migrationcomplete' { 'Complete' } 'migrationinprogress' { 'In progress' } 'premigration' { 'Not started' } default { 'Unknown' } }
        $rows = @([pscustomobject]@{ 'Policy migration' = $stateText; 'Value in Graph' = $(if ($state) { $state } else { 'None' }); 'Legacy MFA and SSPR settings' = $(switch ($stateText) { 'Complete' { 'Ignored' } 'Unknown' { 'Unknown' } default { 'Still count' } }) })
        $link = [ordered]@{ 'Migrate to the Authentication methods policy' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-methods-manage' }
        $steps = @(
            'Go to **Entra ID** > **Authentication methods** > **Policies** and turn on the methods that people use now.'
            'Compare them with **Users** > **Per-user MFA** > **service settings** and with **Password reset**.'
            'Test signing in and resetting a password.'
            'Select **Manage migration** and set the state to **Migration Complete**.'
        )
        $watchOut = 'After Migration Complete only the new policy counts. You can go back to **Migration in progress** when something was missed.'
        switch ($state.Trim().ToLowerInvariant()) {
            'migrationcomplete' { Complete-CAInvTest -Passed $true -Summary 'The migration to the authentication methods policy is complete, so it decides which methods people can use.' -Table $rows -Evidence $policy -Fix 'Nothing to fix.' }
            'migrationinprogress' {
                $fix = Format-CAInvFix -Goal 'set the migration state to **Migration Complete**.' -Steps $steps -WatchOut $watchOut -Link $link
                Complete-CAInvTest -Passed $false -Summary 'The migration to the authentication methods policy is still in progress, so legacy MFA and SSPR settings can still apply.' -Table $rows -Expected $expected -Evidence $policy -Fix $fix
            }
            'premigration' {
                $fix = Format-CAInvFix -Goal 'migrate to the authentication methods policy.' -Steps (@('Go to **Entra ID** > **Authentication methods** > **Policies** > **Manage migration** and set **Migration in progress**. Both policies then count, so nobody loses a method.') + $steps) -WatchOut $watchOut -Link $link
                Complete-CAInvTest -Passed $false -Summary 'The migration to the authentication methods policy has not started, so the legacy MFA and SSPR settings still apply.' -Table $rows -Expected $expected -Evidence $policy -Fix $fix
            }
            default {
                $fix = Format-CAInvFix -Goal 'let the check read a migration state that it knows.' -Steps @(
                    'Go to **Entra ID** > **Authentication methods** > **Policies** > **Manage migration** and look at the state.'
                    'Run the test again. Does it stay the same? Report the value in the table at https://github.com/0125joel/CAInventory/issues.'
                )
                Complete-CAInvTest -Investigate -Undecided -Summary 'The policy migration state is missing or not recognized.' -Table $rows -Evidence $policy -Fix $fix
            }
        }
    }
    catch { Complete-CAInvTest -Investigate -Summary "The policy migration state could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so its migration state can be checked.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
