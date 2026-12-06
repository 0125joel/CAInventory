function Test-MpCAInvAuth01 {
    [MaesterTest(Id='MP.CA.Inv.Auth-01',Title='Authentication methods policy per method',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag=('Auth','Wave-Admins','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $configs = @(Get-CAInvProperty $policy[0] 'authenticationMethodConfigurations' @())
        if ($configs.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No method configurations were returned; assess the legacy MFA and SSPR policies.'
        }
        $migration = Get-CAInvProperty $policy[0] 'policyMigrationState' ''
        $summary = "Inventoried $($configs.Count) method configurations; migration state: $migration. Collection is not proof of enforcement or complete targeting."
        Complete-CAInvTest -Passed $true -Summary $summary -Evidence $configs
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication methods policy could not be inventoried: $($_.Exception.Message)" }
}
