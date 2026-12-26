function Test-MpCAInvAuth13 {
    [MaesterTest(Id='MP.CA.Inv.Auth-13',Title='Every user meets the method minimum',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'GroupMember.Read.All', 'User.Read.All'
    try {
        $users = @(Read-CAInvRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' -Fix 'Nothing to fix: there is no user to judge.' }
        $map = Read-CAInvConfig 'method-strength-map'
        if (-not $map.methods) { throw 'The method strength map is missing methods.' }
        $below = [System.Collections.Generic.List[object]]::new()
        $unknown = [System.Collections.Generic.List[object]]::new()
        $blocked = [System.Collections.Generic.HashSet[string]]::new()
        $open = @{}
        foreach ($user in $users) {
            $measure = Measure-CAInvUserMethodMinimum -User $user -Map $map
            if ($measure.NotAllowed) { [void]$blocked.Add([string]$user.Id) }
            if ($null -eq $measure.MeetsMinimum) { $unknown.Add($user); $open[[string]$user.Id] = [string]$measure.Open }
            elseif ($measure.MeetsMinimum -eq $false) { $below.Add($user) }
        }
        # V10 (Learn): a registered external MFA method counts as MFA. It is read only for the users who would be judged unable to do MFA.
        # With a weight minimum an external method has no weight in the strength map, so it is Investigate, not Failed.
        $external = Get-CAInvExternalMfaUser -UserId @($below | ForEach-Object { [string]$_.Id })
        $belowNow = @($below.ToArray())
        $below.Clear()
        foreach ($user in $belowNow) {
            if (-not $external[[string]$user.Id]) { $below.Add($user); continue }
            if ($null -eq $map.defaultMinimumWeight) { continue }
            $open[[string]$user.Id] = 'External'
            $unknown.Add($user)
        }
        $rows = @(foreach ($group in @(@{ Users = $below; Issue = $(if ($null -ne $map.defaultMinimumWeight) { 'Strongest method is below the minimum' } else { 'No registered method counts as MFA' }) }, @{ Users = $unknown; Issue = 'Has methods the strength map does not recognize' })) {
            foreach ($user in $group.Users) {
                $labels = @(foreach ($method in @($user.Methods)) {
                    $entry = $map.methods.PSObject.Properties[[string]$method]
                    if ($entry -and $entry.Value.label) { [string]$entry.Value.label } else { [string]$method }
                })
                [pscustomobject]@{
                    User    = [string]$user.UserPrincipalName
                    Issue   = $(if ($blocked.Contains([string]$user.Id)) { 'Registered, but the method is not allowed' } else { switch ($open[[string]$user.Id]) {
                        'Certificate' { 'The certificate rules decide whether it counts as MFA' }
                        'Legacy' { 'Not allowed in the methods policy, but a legacy setting can still allow it' }
                        'NotRead' { 'The methods policy could not be read' }
                        'External' { 'Registered external MFA: a weight minimum cannot judge it' }
                        default { $group.Issue }
                    } })
                    Methods = $(if ($labels.Count -gt 0) { $labels } else { 'none' })
                }
            }
        })
        $affected = @(@($below.ToArray()) + @($unknown.ToArray()) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
        $expected = 'Every user has at least one registered method that meets the minimum (by default a method that counts toward MFA).'
        $facts = [ordered]@{ Minimum = $(if ($null -ne $map.defaultMinimumWeight) { "Weight $($map.defaultMinimumWeight) or higher in config/method-strength-map.json." } else { 'A method that counts toward MFA.' }) }
        $minimumStep = if ($null -ne $map.defaultMinimumWeight) { 'Check that `defaultMinimumWeight` in `config/method-strength-map.json` is meant to be this high.' }
        $causes = @($open.Values | Sort-Object -Unique)
        $unknownStep = @(
            if ('Certificate' -in $causes) { 'Go to **Entra ID** > **Authentication methods** > **Policies** > **Certificate-based authentication** > **Configure** and check that the certificate of these users counts as multifactor.' }
            if ('Legacy' -in $causes) { 'Complete the migration to the methods policy (`MP.CA.Inv.Auth-02`). Until then a legacy MFA setting can still allow the method.' }
            if ('NotRead' -in $causes) { 'Give the account or app that runs Maester `Policy.Read.All`, so that the check can read the methods policy.' }
            if ('External' -in $causes) { 'The strength map gives an external method no weight, so `defaultMinimumWeight` cannot judge it. Check whether that minimum should apply to external MFA.' }
            if ('Method' -in $causes) { 'For a method the pack does not know, look at the user in the Entra admin center and add the method to `config/method-strength-map.json`, or update the pack.' }
        )
        $onlyMethod = @($causes | Where-Object { $_ -ne 'Method' }).Count -eq 0
        $evidence = @([pscustomobject]@{ minimumWeight = $map.defaultMinimumWeight; usersChecked = $users.Count; belowMinimum = $below.ToArray(); notRecognized = $unknown.ToArray() })
        if ($below.Count -gt 0) {
            $summary = if ($null -ne $map.defaultMinimumWeight) { "$(Format-CAInvCount $below.Count 'user') $(if ($below.Count -eq 1) { 'has' } else { 'have' }) no method that meets the configured minimum." }
                elseif ($blocked.Count -gt 0) { "$(Format-CAInvCount $below.Count 'user') cannot meet an MFA requirement: no registered method counts as MFA, or it is not allowed." }
                else { "$(Format-CAInvCount $below.Count 'user') $(if ($below.Count -eq 1) { 'has' } else { 'have' }) no registered method that counts as MFA, so they cannot meet an MFA requirement." }
            if ($unknown.Count -gt 0) { $summary += if ($onlyMethod) { " $(Format-CAInvCount $unknown.Count 'other user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) methods that are not recognized." } else { " For $(Format-CAInvCount $unknown.Count 'other user') it is not known; the table says why." } }
            $fix = Format-CAInvFix -Goal 'give every user in the table a method that meets the minimum.' -Steps @(
                'Start with the users who have a role or sign in often.'
                'Let them register a method at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo). A registration campaign helps for large groups, a Temporary Access Pass for people without any method.'
                if ($blocked.Count -gt 0) { 'Is the registered method not allowed? Let them register another one, or allow it under **Entra ID** > **Authentication methods** > **Policies**.' }
                'Disable accounts that nobody uses.'
                $minimumStep
                $unknownStep | Select-Object -First 1
            ) -WatchOut 'A user below the minimum is stopped as soon as a policy requires MFA.' -Link ([ordered]@{ 'Authentication strengths' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths' })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($unknown.Count -gt 0) {
            $fix = Format-CAInvFix -Goal $(if ($onlyMethod) { 'let the check know the methods in the table.' } else { 'find out whether the users in the table can do MFA.' }) -Steps @($unknownStep + 'Run the test again.')
            if (($causes -join '') -eq 'NotRead') { return Complete-CAInvTest -Skipped -Expected $expected -Summary "Not measured for $(Format-CAInvCount $unknown.Count 'user'): the methods policy could not be read, so it is not known whether their method is allowed." -Table $rows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix }
            return Complete-CAInvTest -Investigate -Expected $expected -Summary "$(if ($onlyMethod) { "$(Format-CAInvCount $unknown.Count 'user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) methods that are not recognized, so it is unclear whether they meet the minimum." } else { "It is not known whether $(Format-CAInvCount $unknown.Count 'user') can do MFA. The table says why." })" -Table $rows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        $sample = @($users | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ UserPrincipalName = $_.UserPrincipalName; Methods = $_.Methods } })
        Complete-CAInvTest -Passed $true -Summary "Every user has a registered method that meets the minimum ($(Format-CAInvCount $users.Count 'user') checked)." -Fact $facts -Evidence @([pscustomobject]@{ minimumWeight = $map.defaultMinimumWeight; usersChecked = $users.Count; firstUsers = $sample }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method minimum could not be checked: $($_.Exception.Message)" -Expected 'The registration report and the method strength map can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
