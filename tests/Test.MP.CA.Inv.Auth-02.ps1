function Test-MpCAInvAuth02 {
    [MaesterTest(Id='MP.CA.Inv.Auth-02',Title='Authentication methods policy migration status',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cisa-scuba:MS.AAD.3.4',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $state = [string](Get-CAInvProperty $policy[0] 'policyMigrationState' '')
        $expected = 'The migration is complete, so the authentication methods policy is the only place that decides which methods people can use.'
        switch ($state.Trim().ToLowerInvariant()) {
            'migrationcomplete' { Complete-CAInvTest -Passed $true -Summary 'The migration to the authentication methods policy is complete, so it decides which methods people can use.' }
            'migrationinprogress' { Complete-CAInvTest -Passed $false -Summary 'The migration to the authentication methods policy is still in progress, so legacy MFA and SSPR settings can still apply.' -Expected $expected }
            'premigration' { Complete-CAInvTest -Passed $false -Summary 'The migration to the authentication methods policy has not started, so the legacy MFA and SSPR settings still apply.' -Expected $expected }
            default { Complete-CAInvTest -Skipped -Summary "The policy migration state is missing or not recognized: '$state'." }
        }
    }
    catch { Complete-CAInvTest -Investigate -Summary "The policy migration state could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so its migration state can be checked.' }
}
