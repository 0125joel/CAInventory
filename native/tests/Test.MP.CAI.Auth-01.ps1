function Test-MpCaiAuth01 {
    [MaesterTest(Id='MP.CAI.Auth-01',Title='Authentication methods policy per method',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CaiGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $configs = @(Get-CaiProperty $policy[0] 'authenticationMethodConfigurations' @())
        if ($configs.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No method configurations were returned; assess the legacy MFA and SSPR policies.'
        }
        $migration = Get-CaiProperty $policy[0] 'policyMigrationState' ''
        $summary = "Inventoried $($configs.Count) method configurations; migration state: $migration. Collection is not proof of enforcement or complete targeting."
        Complete-CaiTest -Passed $true -Summary $summary -Evidence $configs
    }
    catch { Complete-CaiTest -Investigate -Summary "Authentication methods policy could not be inventoried: $($_.Exception.Message)" }
}
