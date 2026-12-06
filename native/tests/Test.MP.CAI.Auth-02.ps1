function Test-MpCaiAuth02 {
    [MaesterTest(Id='MP.CAI.Auth-02',Title='Authentication methods policy migration status',Severity='High',Service='Graph',Product='entra',Control='cisa-scuba:MS.AAD.3.4',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CaiGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $state = [string](Get-CaiProperty $policy[0] 'policyMigrationState' '')
        switch ($state.Trim().ToLowerInvariant()) {
            'migrationcomplete' { Complete-CaiTest -Passed $true -Summary 'Migration is complete; the authentication methods policy is authoritative.' }
            'migrationinprogress' { Complete-CaiTest -Passed $false -Summary 'Migration is in progress; legacy settings may still apply.' }
            'premigration' { Complete-CaiTest -Passed $false -Summary 'The tenant is in pre-migration; legacy settings are still honored.' }
            default { Complete-CaiTest -Skipped -Summary "The policy migration state is missing or unrecognized: '$state'." }
        }
    }
    catch { Complete-CaiTest -Investigate -Summary "Policy migration could not be assessed: $($_.Exception.Message)" }
}
