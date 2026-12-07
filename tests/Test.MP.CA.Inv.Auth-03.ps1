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
            return Complete-CAInvTest -Skipped -Summary 'The authentication methods policy returned no method settings, so Temporary Access Pass cannot be checked.'
        }
        $tap = @($configs | Where-Object {
            $_.id -eq 'temporaryAccessPass' -or
            (Get-CAInvProperty $_ '@odata.type' '') -eq '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration'
        })
        if ($tap.Count -gt 1) { throw 'More than one Temporary Access Pass configuration was returned.' }
        if ($tap.Count -eq 0 -or $tap[0].state -ne 'enabled') {
            $offRows = @([pscustomobject]@{ Method = 'Temporary Access Pass'; Status = 'Off' })
            return Complete-CAInvTest -Investigate -Summary 'Temporary Access Pass is not turned on, so a person without a registered method has no way to sign in and register one.' -Table $offRows -Expected 'Temporary Access Pass is on for the people who register their first method, or you have another way to onboard them.' -Evidence $tap
        }
        $config = $tap[0]
        $targetIds = @(@(Get-CAInvProperty $config 'includeTargets' @()) | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') } | Where-Object { $_ -and $_ -ne 'all_users' })
        $names = Resolve-CAInvName -Id $targetIds
        $targets = @(foreach ($target in @(Get-CAInvProperty $config 'includeTargets' @())) {
            $targetId = [string](Get-CAInvProperty $target 'id' '')
            if ($targetId -eq 'all_users') { 'All users' } elseif ($names[$targetId] -and $names[$targetId] -ne $targetId) { $names[$targetId] } else { 'a group' }
        })
        $default = Get-CAInvProperty $config 'defaultLifetimeInMinutes' $null
        $maximum = Get-CAInvProperty $config 'maximumLifetimeInMinutes' $null
        $once = Get-CAInvProperty $config 'isUsableOnce' $null
        $rows = @([pscustomobject]@{
            Status                  = 'On'
            'Default lifetime'      = $(if ($null -ne $default) { "$default minutes" } else { 'unknown' })
            'Longest lifetime'      = $(if ($null -ne $maximum) { "$maximum minutes" } else { 'unknown' })
            'One-time use'          = $(if ($once -is [bool]) { $once } else { 'unknown' })
            Targets                 = $(if ($targets.Count -gt 0) { $targets -join ', ' } else { 'No one' })
        })
        $lifetime = if ($null -ne $default) { " A code lasts $default minutes by default." } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Temporary Access Pass is on, so people without a registered method can sign in and register one.$lifetime" -Table $rows -Evidence $tap
    }
    catch { Complete-CAInvTest -Investigate -Summary "Temporary Access Pass could not be checked: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so the Temporary Access Pass setting can be checked.' }
}
