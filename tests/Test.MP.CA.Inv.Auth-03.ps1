function Test-MpCAInvAuth03 {
    [MaesterTest(Id='MP.CA.Inv.Auth-03',Title='Temporary Access Pass as a bootstrap path',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:IM-6',Service='Graph',Tag=('Auth','Wave-Admins','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $configs = @(Get-CAInvProperty $policy[0] 'authenticationMethodConfigurations' @())
        if ($configs.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No authentication method configurations were returned, so TAP state is unknown.'
        }
        $tap = @($configs | Where-Object {
            $_.id -eq 'temporaryAccessPass' -or
            (Get-CAInvProperty $_ '@odata.type' '') -eq '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration'
        })
        if ($tap.Count -gt 1) { throw 'More than one Temporary Access Pass configuration was returned.' }
        if ($tap.Count -eq 0 -or $tap[0].state -ne 'enabled') {
            return Complete-CAInvTest -Investigate -Summary 'Temporary Access Pass is not enabled; review the onboarding bootstrap path.' -Evidence $tap
        }
        $migration = Get-CAInvProperty $policy[0] 'policyMigrationState' ''
        Complete-CAInvTest -Passed $true -Summary "Temporary Access Pass is enabled. Verify targeting and lifetime; TAP is not phishing-resistant. Migration state: $migration." -Evidence $tap
    }
    catch { Complete-CAInvTest -Investigate -Summary "Temporary Access Pass could not be assessed: $($_.Exception.Message)" }
}
