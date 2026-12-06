function Test-MpCAInvAuth02 {
    [MaesterTest(Id='MP.CA.Inv.Auth-02',Title='Authentication methods policy migration status',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cisa-scuba:MS.AAD.3.4',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $state = [string](Get-CAInvProperty $policy[0] 'policyMigrationState' '')
        switch ($state.Trim().ToLowerInvariant()) {
            'migrationcomplete' { Complete-CAInvTest -Passed $true -Summary 'Migration is complete; the authentication methods policy is authoritative.' }
            'migrationinprogress' { Complete-CAInvTest -Passed $false -Summary 'Migration is in progress; legacy settings may still apply.' }
            'premigration' { Complete-CAInvTest -Passed $false -Summary 'The tenant is in pre-migration; legacy settings are still honored.' }
            default { Complete-CAInvTest -Skipped -Summary "The policy migration state is missing or unrecognized: '$state'." }
        }
    }
    catch { Complete-CAInvTest -Investigate -Summary "Policy migration could not be assessed: $($_.Exception.Message)" }
}
