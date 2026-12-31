function Test-MpCAInvAuth13 {
    [MaesterTest(Id='MP.CA.Inv.Auth-13',Title='Every user meets the method minimum',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'GroupMember.Read.All', 'User.Read.All'
    try {
        $users = @(Read-CAInvRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'The registration report returned no rows after guest and synchronization-account filtering, so no user can be judged.' -Fix (Get-CAInvReadFix -Permission $permission) }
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
        # V10 (Learn): a registered external MFA method counts as MFA, when its configuration is on and targets the user (helper).
        # E19: the users with an uncertain method are read too, so a Duo registration can settle them.
        # With a weight minimum an external method has no weight in the strength map, so it is Investigate, not Failed.
        $uncertainIds = @($unknown | ForEach-Object { [string]$_.Id })
        $uncertainExternal = @{}
        $uncertainGone = @()
        $ignoredUnread = @{}
        try { $uncertainExternal = Get-CAInvExternalMfaUser -UserId $uncertainIds -Unread ([ref]$ignoredUnread) -Gone ([ref]$uncertainGone) }
        catch { if (-not (Test-CAInvReadError $_)) { throw } }
        # E04: a user whose external methods cannot be read is unknown for that user only. A user Graph no longer knows (404) is left out.
        $externalUnread = @{}
        $externalGone = @()
        $external = Get-CAInvExternalMfaUser -UserId @($below | ForEach-Object { [string]$_.Id }) -Unread ([ref]$externalUnread) -Gone ([ref]$externalGone)
        $goneIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($id in @($externalGone) + @($uncertainGone)) { [void]$goneIds.Add([string]$id) }
        $externalReason = @{}
        $belowNow = @($below.ToArray())
        $below.Clear()
        foreach ($user in $belowNow) {
            $id = [string]$user.Id
            if ($goneIds.Contains($id)) { continue }
            if ($externalUnread.ContainsKey($id)) { $open[$id] = 'ExternalRead'; $externalReason[$id] = [string]$externalUnread[$id]; $unknown.Add($user); continue }
            if (-not $external[$id]) { $below.Add($user); continue }
            if ($null -eq $map.defaultMinimumWeight) { continue }
            $open[$id] = 'External'
            $unknown.Add($user)
        }
        $unknownNow = @($unknown.ToArray())
        $unknown.Clear()
        foreach ($user in $unknownNow) {
            $id = [string]$user.Id
            if ($goneIds.Contains($id)) { $open.Remove($id); continue }
            # An uncertain user with a registered external method that counts is able to do MFA, unless a weight minimum needs a weight.
            if ($uncertainExternal[$id] -and $null -eq $map.defaultMinimumWeight) { $open.Remove($id); continue }
            $unknown.Add($user)
        }
        # An enabled member without a row in the report was not checked, so it can never be Passed.
        $noRow = @()
        $noRowError = ''
        try {
            $reported = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Read-CAInvGraph 'reports/authenticationMethods/userRegistrationDetails' | ForEach-Object { [string]$_.id }), [System.StringComparer]::OrdinalIgnoreCase)
            $noRow = @(Get-CAInvCoverageUser | Where-Object { [string]$_.userType -ne 'Guest' -and -not $reported.Contains([string]$_.id) })
            if ($noRow.Count -gt 0) {
                $sync = @(Get-CAInvRoleHolderIds -RoleId 'd29b2b05-8046-44ba-8758-1e26182fcf32')
                $noRow = @($noRow | Where-Object { [string]$_.id -notin $sync })
            }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $noRowError = [string]$_.Exception.Message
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
                        'ExternalRead' { [string]$externalReason[[string]$user.Id] }
                        default { $group.Issue }
                    } })
                    Methods = $(if ($labels.Count -gt 0) { $labels } else { 'none' })
                }
            }
        })
        $rows += @($noRow | ForEach-Object { [pscustomobject]@{ User = [string]$_.userPrincipalName; Issue = 'Not in the registration report'; Methods = 'not known' } })
        $affected = @(@($below.ToArray()) + @($unknown.ToArray()) + @($noRow) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
        $expected = 'Every user has at least one registered method that meets the minimum (by default a method that counts toward MFA).'
        $facts = [ordered]@{ Minimum = $(if ($null -ne $map.defaultMinimumWeight) { "Weight $($map.defaultMinimumWeight) or higher in config/method-strength-map.json." } else { 'A method that counts toward MFA.' }) }
        if ($noRow.Count -gt 0) { $facts['Not in the report'] = "$(Format-CAInvCount $noRow.Count 'enabled member') $(if ($noRow.Count -eq 1) { 'has' } else { 'have' }) no row in the registration report." }
        if ($noRowError) { $facts['Not read'] = "Whether every enabled member is in the report: $noRowError" }
        $minimumStep = if ($null -ne $map.defaultMinimumWeight) { 'Check that `defaultMinimumWeight` in `config/method-strength-map.json` is meant to be this high.' }
        $causes = @($open.Values | Sort-Object -Unique)
        $unknownStep = @(
            if ('Certificate' -in $causes) { 'Go to **Entra ID** > **Authentication methods** > **Policies** > **Certificate-based authentication** > **Configure** and check that the certificate of these users counts as multifactor.' }
            if ('Legacy' -in $causes) { 'Complete the migration to the methods policy (`MP.CA.Inv.Auth-02`). Until then a legacy MFA setting can still allow the method.' }
            if ('NotRead' -in $causes) { 'Give the account or app that runs Maester `Policy.Read.All`, so that the check can read the methods policy.' }
            if ('External' -in $causes) { 'The strength map gives an external method no weight, so `defaultMinimumWeight` cannot judge it. Check whether that minimum should apply to external MFA.' }
            if (@($externalReason.Values | Where-Object { $_ -like '*could not be decided*' }).Count -gt 0) { 'For external MFA that could not be decided, open the user in the Entra admin center, look under **Authentication methods** and compare the external method with **Entra ID** > **Authentication methods** > **Policies**.' }
            if (@($externalReason.Values | Where-Object { $_ -notlike '*could not be decided*' }).Count -gt 0) { 'Give the account or app that runs Maester `UserAuthenticationMethod.Read.All`, so that the external MFA methods of these users can be read.' }
            if ('Method' -in $causes) { 'For a method the pack does not know, look at the user in the Entra admin center and add the method to `config/method-strength-map.json`, or update the pack.' }
        )
        $onlyMethod = @($causes | Where-Object { $_ -ne 'Method' }).Count -eq 0
        $evidence = @([pscustomobject]@{ minimumWeight = $map.defaultMinimumWeight; usersChecked = $users.Count; belowMinimum = $below.ToArray(); notRecognized = $unknown.ToArray(); notInReport = @($noRow | ForEach-Object { [pscustomobject]@{ Id = $_.id; UserPrincipalName = $_.userPrincipalName } }) })
        if ($below.Count -gt 0) {
            $summary = if ($null -ne $map.defaultMinimumWeight) { "$(Format-CAInvCount $below.Count 'user') $(if ($below.Count -eq 1) { 'has' } else { 'have' }) no method that meets the configured minimum." }
                elseif ($blocked.Count -gt 0) { "$(Format-CAInvCount $below.Count 'user') cannot meet an MFA requirement: no registered method counts as MFA, or it is not allowed." }
                else { "$(Format-CAInvCount $below.Count 'user') $(if ($below.Count -eq 1) { 'has' } else { 'have' }) no registered method that counts as MFA, so they cannot meet an MFA requirement." }
            if ($unknown.Count -gt 0) { $summary += if ($onlyMethod) { " $(Format-CAInvCount $unknown.Count 'other user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) methods that are not recognized." } else { " For $(Format-CAInvCount $unknown.Count 'other user') it is not known; the table says why." } }
            $fix = Format-CAInvFix -Goal 'give every user in the table a method that meets the minimum.' -Steps @(
                'Start with the users who have a role or sign in often.'
                'Let them register a method at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo). A registration campaign helps for large groups, a Temporary Access Pass for people without any method.'
                if ($blocked.Count -gt 0) { 'Is the registered method not allowed? Let them register another one, or allow it under **Entra ID** > **Authentication methods** > **Policies**.' }
                'Disable accounts that nobody uses, but never an emergency account: it rarely signs in.'
                $minimumStep
                $unknownStep | Select-Object -First 1
            ) -WatchOut 'A user below the minimum is stopped as soon as a policy requires MFA.' -Link ([ordered]@{ 'Authentication strengths' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths' })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($unknown.Count -gt 0) {
            $fix = Format-CAInvFix -Goal $(if ($onlyMethod) { 'let the check know the methods in the table.' } else { 'find out whether the users in the table can do MFA.' }) -Steps @($unknownStep + 'Run the test again.')
            # Only data that could not be read is open: no user is proven below the minimum, so it is Investigate with the reason.
            if ($causes.Count -gt 0 -and @($causes | Where-Object { $_ -notin 'NotRead', 'ExternalRead' }).Count -eq 0) {
                $readReasons = @()
                if ('NotRead' -in $causes) { $readReasons += 'the methods policy could not be read, so it is not known whether their method is allowed.' }
                if ('ExternalRead' -in $causes) { $readReasons += [string](@($externalReason.Values | Sort-Object)[0]) }
                return Complete-CAInvTest -Investigate -Undecided -Expected $expected -Summary "Not measured for $(Format-CAInvCount $unknown.Count 'user'): $($readReasons -join ' ')" -Table $rows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
            }
            return Complete-CAInvTest -Investigate -Expected $expected -Summary "$(if ($onlyMethod) { "$(Format-CAInvCount $unknown.Count 'user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) methods that are not recognized, so it is unclear whether they meet the minimum." } else { "It is not known whether $(Format-CAInvCount $unknown.Count 'user') can do MFA. The table says why." })" -Table $rows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($noRowError) { throw $noRowError }
        if ($noRow.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'find out whether the members in the table can do MFA.' -Steps @(
                'Was the account made or switched on today? The report can be a day behind: run the test again tomorrow.'
                'Otherwise open the user in the Entra admin center and look under **Authentication methods**.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Expected $expected -Summary "Every member in the registration report has a method that meets the minimum, but $(Format-CAInvCount $noRow.Count 'enabled member') $(if ($noRow.Count -eq 1) { 'is' } else { 'are' }) not in it." -Table $rows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        $sample = @($users | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ UserPrincipalName = $_.UserPrincipalName; Methods = $_.Methods } })
        Complete-CAInvTest -Passed $true -Summary "Every user has a registered method that meets the minimum ($(Format-CAInvCount $users.Count 'user') checked)." -Fact $facts -Evidence @([pscustomobject]@{ minimumWeight = $map.defaultMinimumWeight; usersChecked = $users.Count; firstUsers = $sample }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method minimum could not be checked: $($_.Exception.Message)" -Expected 'The registration report and the method strength map can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
