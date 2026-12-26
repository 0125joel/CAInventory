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
            return Complete-CAInvTest -Skipped -Summary 'The authentication methods policy returned no method settings, so Temporary Access Pass cannot be checked.' -Evidence $policy -Fix 'Nothing to fix: there is no method setting to judge. `MP.CA.Inv.Auth-02` shows whether the legacy MFA and SSPR policies still decide.'
        }
        $tap = @($configs | Where-Object {
            $_.id -eq 'temporaryAccessPass' -or
            (Get-CAInvProperty $_ '@odata.type' '') -eq '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration'
        })
        if ($tap.Count -gt 1) { throw 'More than one Temporary Access Pass configuration was returned.' }
        $link = [ordered]@{ 'Configure Temporary Access Pass' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass' }
        $where = 'Go to **Entra ID** > **Authentication methods** > **Policies** > **Temporary Access Pass**.'
        $desk = 'Your service desk gives out the codes. They must check who is asking before they do.'
        $onceNote = 'With one-time use, a person has to finish registering within 10 minutes after signing in with the code.'
        if ($tap.Count -eq 0 -or $tap[0].state -ne 'enabled') {
            $offRows = @([pscustomobject]@{ Method = 'Temporary Access Pass'; Status = 'Off' })
            $fix = Format-CAInvFix -Goal 'turn on Temporary Access Pass for all users, with one-time use.' -Steps @(
                $where
                'Set **Enable** to on and set the values below.'
                'Save, and tell the service desk how to give out a code.'
            ) -Settings ([ordered]@{ 'Enable' = 'On'; 'Include' = 'All users'; 'Configure > Require one-time use' = 'Yes' }) -WatchOut $desk, $onceNote -Link $link
            $raw = if ($tap.Count -gt 0) { $tap } else { $configs }
            return Complete-CAInvTest -Passed $false -Summary 'Temporary Access Pass is off. Someone without a registered method has no safe way to register the first one where a policy asks for MFA.' -Table $offRows -Expected 'Temporary Access Pass is on for all users and a code works only once.' -Evidence $raw -Fix $fix
        }
        $config = $tap[0]
        $targetIds = @(@(Get-CAInvProperty $config 'includeTargets' @()) | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') } | Where-Object { $_ -and $_ -ne 'all_users' })
        $names = Resolve-CAInvName -Id $targetIds
        $targets = @(foreach ($target in @(Get-CAInvProperty $config 'includeTargets' @())) {
            $targetId = [string](Get-CAInvProperty $target 'id' '')
            if ($targetId -eq 'all_users') { 'All users' } elseif ($names[$targetId] -and $names[$targetId] -ne $targetId) { $names[$targetId] } else { 'a group' }
        })
        $excluded = @(Get-CAInvProperty $config 'excludeTargets' @() | Where-Object { $_ })
        $default = Get-CAInvProperty $config 'defaultLifetimeInMinutes' $null
        $maximum = Get-CAInvProperty $config 'maximumLifetimeInMinutes' $null
        $once = Get-CAInvProperty $config 'isUsableOnce' $null
        $rows = @([pscustomobject]@{
            Status                  = 'On'
            'Default lifetime'      = $(if ($null -ne $default) { "$default minutes" } else { 'unknown' })
            'Longest lifetime'      = $(if ($null -ne $maximum) { "$maximum minutes" } else { 'unknown' })
            'One-time use'          = $(if ($once -is [bool]) { $once } else { 'unknown' })
            Targets                 = $(if ($targets.Count -gt 0) { $targets -join ', ' } else { 'No one' })
            Excluded                = $(if ($excluded.Count -gt 0) { $excluded.Count } else { 'None' })
        })
        # Microsoft Learn gives no line on targets or use. The Zero Trust Assessment asks for all users (21845) and one-time use (21846).
        $gaps = @()
        if (@(Get-CAInvProperty $config 'includeTargets' @() | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -eq 'all_users' }).Count -eq 0) { $gaps += 'it does not target all users' }
        if ($once -is [bool] -and -not $once) { $gaps += 'a code can be used more than once' }
        if ($gaps.Count -gt 0) {
            $settings = [ordered]@{}
            if ($gaps -contains 'it does not target all users') { $settings['Include'] = 'All users' }
            $multi = $gaps -contains 'a code can be used more than once'
            if ($multi) { $settings['Configure > Require one-time use'] = 'Yes' }
            $fix = Format-CAInvFix -Goal 'set Temporary Access Pass as below.' -Steps @(
                $where
                'Set the values below and save.'
            ) -Settings $settings -WatchOut (@($desk) + @(if ($multi) { $onceNote })) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Temporary Access Pass is on, but $($gaps -join ' and ')." -Table $rows -Expected 'Temporary Access Pass is on for all users and a code works only once (Microsoft Zero Trust Assessment, tests 21845 and 21846).' -Evidence $tap -Fix $fix
        }
        $reach = if ($excluded.Count -gt 0) { "all users except $(Format-CAInvCount $excluded.Count 'excluded group')" } else { 'all users' }
        if ($once -isnot [bool]) {
            return Complete-CAInvTest -Skipped -SkipReason 'One-time use not returned' -Summary "Temporary Access Pass is on for $reach, but the setting that says whether a code works only once was not returned." -Table $rows -Evidence $tap -Fix (Format-CAInvFix -Goal 'check one-time use by hand.' -Steps @(
                $where
                'Under **Configure**, **Require one-time use** must be **Yes**.'
                'Run the test again.'
            ) -Link $link)
        }
        Complete-CAInvTest -Passed $true -Summary "Temporary Access Pass is on for $reach, and a code works only once." -Table $rows -Evidence $tap -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Temporary Access Pass could not be checked: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so the Temporary Access Pass setting can be checked.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
