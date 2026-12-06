function Test-MpCaiAuth03 {
    [MaesterTest(Id='MP.CAI.Auth-03',Title='Temporary Access Pass as a bootstrap path',Severity='Medium',Service='Graph',Product='entra',Control='mcsb-v2:IM-6',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policy = @(Read-CaiGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
        $configs = @(Get-CaiProperty $policy[0] 'authenticationMethodConfigurations' @())
        if ($configs.Count -eq 0) {
            return Complete-CaiTest -Skipped -Summary 'No authentication method configurations were returned, so TAP state is unknown.'
        }
        $tap = @($configs | Where-Object {
            $_.id -eq 'temporaryAccessPass' -or
            (Get-CaiProperty $_ '@odata.type' '') -eq '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration'
        })
        if ($tap.Count -gt 1) { throw 'More than one Temporary Access Pass configuration was returned.' }
        if ($tap.Count -eq 0 -or $tap[0].state -ne 'enabled') {
            return Complete-CaiTest -Investigate -Summary 'Temporary Access Pass is not enabled; review the onboarding bootstrap path.' -Evidence $tap
        }
        $migration = Get-CaiProperty $policy[0] 'policyMigrationState' ''
        Complete-CaiTest -Passed $true -Summary "Temporary Access Pass is enabled. Verify targeting and lifetime; TAP is not phishing-resistant. Migration state: $migration." -Evidence $tap
    }
    catch { Complete-CaiTest -Investigate -Summary "Temporary Access Pass could not be assessed: $($_.Exception.Message)" }
}
