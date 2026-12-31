function Test-MpCAInvCondition03 {
    [MaesterTest(Id='MP.CA.Inv.Condition-03',Title='Sign-in frequency for administrators',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-session',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'Organization.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All'
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $controls = @('signInFrequency', 'persistentBrowser', 'applicationEnforcedRestrictions', 'cloudAppSecurity')
        $withControls = @($policies | Where-Object {
            $policy = $_
            @($controls | Where-Object { Get-CAInvProperty $policy "sessionControls.$_.isEnabled" $false }).Count -gt 0
        })
        $expected = 'A policy that is on, for all resources, makes every administrator sign in again within 4 hours (24 hours without Entra ID P2), and never keeps the browser session.'
        $link = [ordered]@{ 'Adaptive session lifetime policies' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime' }
        $settings = [ordered]@{
            'Users, include'             = 'Directory roles: your administrator roles'
            'Users, exclude'             = 'Emergency accounts'
            'Target resources'           = 'All resources'
            'Conditions'                 = 'None'
            'Session, sign-in frequency' = '4 hours or less, or Every time (without Entra ID P2 at most 24 hours)'
            'Session, persistent browser' = 'Never persistent'
        }
        # The role names for the fix. The file is part of the pack.
        try {
            $names = @((Read-CAInvConfig -Name 'admin-roles').phishingResistantRoleTemplateIds.ids.PSObject.Properties.Name | Sort-Object)
            if ($names.Count -gt 0) { $settings['Users, include'] = "Directory roles: $($names -join ', ')" }
        }
        catch { Write-Verbose "The role names could not be read: $($_.Exception.Message)" }
        $createGoal = 'create a policy that limits the sign-in session of administrators.'
        $watch = 'Exclude your emergency accounts before you set the policy to **On**.'
        if ($withControls.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No policy sets a session control, so every session lasts as long as the defaults allow.' -Fact ([ordered]@{ 'Policies' = "None of $($policies.Count) sets a session control." }) -Expected $expected -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix (Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -WatchOut $watch -Link $link)
        }
        function Get-SessionText($Policy) {
            $parts = [System.Collections.Generic.List[string]]::new()
            if (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false) {
                if ([string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -eq 'everyTime') { $parts.Add('Sign-in frequency: every time') }
                elseif (-not (Test-KnownInterval $Policy)) { $parts.Add('Sign-in frequency: an interval this check does not know') }
                else {
                    $value = Get-CAInvProperty $Policy 'sessionControls.signInFrequency.value' ''
                    $type = Get-CAInvProperty $Policy 'sessionControls.signInFrequency.type' ''
                    $parts.Add("Sign-in frequency: every $value $type")
                }
            }
            if (Get-CAInvProperty $Policy 'sessionControls.persistentBrowser.isEnabled' $false) {
                $mode = [string](Get-CAInvProperty $Policy 'sessionControls.persistentBrowser.mode' '')
                $parts.Add($(if ($mode -eq 'never') { 'Browser session: never persistent' } elseif ($mode -eq 'always') { 'Browser session: always persistent' } else { 'Persistent browser session' }))
            }
            if (Get-CAInvProperty $Policy 'sessionControls.applicationEnforcedRestrictions.isEnabled' $false) { $parts.Add('App enforced restrictions') }
            if (Get-CAInvProperty $Policy 'sessionControls.cloudAppSecurity.isEnabled' $false) { $parts.Add('Defender for Cloud Apps') }
            $parts -join '; '
        }
        function Test-WithinLimit($Policy, $Hours) {
            $every = Get-CAInvSignInFrequencyHour -Policy $Policy
            $null -ne $every -and $every -le $Hours
        }
        # An interval that Microsoft adds later has no known meaning yet, so the number next to it is no proof.
        function Test-KnownInterval($Policy) { Test-CAInvSignInFrequencyKnown -Policy $Policy }
        function Test-AllResources($Policy) { @(Get-CAInvProperty $Policy 'conditions.applications.includeApplications' @()) -contains 'All' }
        # A policy for browsers or for apps counts for its own client apps; a policy for legacy clients only never does.
        function Test-EverySignIn($Policy) {
            $types = @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
            $modern = $types.Count -eq 0 -or 'all' -in $types -or 'browser' -in $types -or 'mobileAppsAndDesktopClients' -in $types
            $modern -and -not (Test-CAInvPolicyBlocks -Policy $Policy) -and @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow ClientApps).Count -eq 0
        }
        # Only an enabled policy applies its session controls; off and report-only policies are shown but not counted.
        $on = @($withControls | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        $off = $withControls.Count - $on.Count
        $on0 = @($policies | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        $slim = @(Get-CAInvPolicyEvidence @($withControls + @(Get-CAInvFullBlockPolicy -Policies $on0 | Where-Object { $_ -notin $withControls })))
        if ($on.Count -eq 0) {
            $rows = @($withControls | Sort-Object displayName | ForEach-Object {
                $row = Get-CAInvPolicyRow -Policy $_
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Session controls' = Get-SessionText $_; Counted = 'No, the policy is not on' }
            })
            # 4 hours is within the limit with every license.
            $ready = @($withControls | Where-Object { (Test-WithinLimit $_ 4) -and (Test-AllResources $_) -and (Test-EverySignIn $_) -and (Test-CAInvPolicyModernClients -Policy $_) } | ForEach-Object displayName)
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy sets a session control, so every session lasts as long as the defaults allow. $(Format-CAInvCount $off 'policy' 'policies') that $(if ($off -eq 1) { 'sets' } else { 'set' }) one $(if ($off -eq 1) { 'is' } else { 'are' }) not counted." -Table $rows -Expected $expected -AffectedObjects $withControls -AffectedObjectType ConditionalAccess -Evidence $slim -Fix (Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -Ready $ready -WatchOut $watch -Link $link)
        }

        # Microsoft Learn gives no number for administrators. The Zero Trust Assessment (21825) decides: at most 4 hours
        # for privileged roles, 24 hours without Entra ID P2. CIS 5.2.2.4 asks for at most 4 hours and never persistent.
        $license = Get-CAInvLicense
        $limit = if ($license.EntraIdP2) { 4 } else { 24 }
        # Per client app (browser, and mobile apps and desktop clients) the sign-in session is judged: a browser and an apps policy count together.
        $clientMap = ConvertTo-CAInvClientAppMap -Policies $on
        $browserOrApps = @($clientMap.browser + $clientMap.apps)
        $requiring = @($on | Where-Object {
            ($_ -in $browserOrApps) -and (Test-AllResources $_) -and (Test-WithinLimit $_ $limit) -and -not (Test-CAInvPolicyBlocks -Policy $_)
        })
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        # A policy for all modern clients covers both parts; a policy for one part only counts through the slices of its part.
        $modern = @($qualifying | Where-Object { Test-CAInvPolicyModernClients -Policy $_ })
        $missing = @()
        $slices = @(Get-CAInvPolicySlice -Policies $qualifying -ClientApp -Missing ([ref]$missing))
        function Get-Counted($Policy) {
            if (-not (Test-CAInvPolicyEnabled -Policy $Policy)) { return 'No, the policy is not on' }
            if (-not (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false)) { return 'No, no sign-in frequency' }
            if (-not (Test-KnownInterval $Policy)) { return 'No, the interval is not known' }
            if (-not (Test-WithinLimit $Policy $limit)) { return "No, longer than $limit hours" }
            if (-not (Test-EverySignIn $Policy)) { return 'No, only part of the sign-ins' }
            if (-not (Test-AllResources $Policy)) { return 'No, not all resources' }
            if (-not (Test-CAInvPolicyModernClients -Policy $Policy)) { return "Yes, for $(if ('browser' -in @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" }
            'Yes'
        }
        $rows = @($withControls | Sort-Object @{ Expression = { -not (Test-CAInvPolicyEnabled -Policy $_) } }, displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Session controls' = Get-SessionText $_; Counted = Get-Counted $_ }
        })
        $expectedAdmins = "Every enabled user with an active administrator role signs in again within $limit hours (Zero Trust Assessment 21825), and never keeps the browser session (CIS 5.2.2.4), through policies that are on for all resources."
        $facts = [ordered]@{}
        if ($off -gt 0) { $facts['Not counted'] = "$(Format-CAInvCount $off 'policy' 'policies') with a session control $(if ($off -eq 1) { 'is' } else { 'are' }) off or report-only." }
        $affected = @($qualifying + $narrowed)
        $settings['Session, sign-in frequency'] = "$limit hours or less, or Every time"
        # Policies that would count if their interval were within the limit. Graph does not say how long it is, so a person looks.
        $unknown = @($on | Where-Object { -not (Test-KnownInterval $_) -and (Test-AllResources $_) -and (Test-EverySignIn $_) })
        if ($qualifying.Count + $unknown.Count -gt 0) {
            $roleConfig = Read-CAInvConfig -Name 'admin-roles'
            $roleIds = Get-CAInvProperty -InputObject $roleConfig -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
            $roleMap = [ordered]@{}
            foreach ($property in @($roleIds.PSObject.Properties)) { $roleMap[[string]$property.Value] = [string]$property.Name }
            if ($roleMap.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'The administrator roles in config/admin-roles.json could not be read.' -Table $rows -Evidence $slim -Fix 'Install the pack again: a file of the pack is missing or damaged, so the administrator roles could not be read.' }
            $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
            if ($holders.Unread.Count -gt 0) { $facts['Not read'] = "The holders of $($holders.Unread -join ', '), so it is not known whether they are covered." }
            # Whoever a policy blocks at every sign-in is covered for both. Such a policy is never one to add users to.
            $full = @(Get-CAInvFullBlockPolicy -Policies $on0)
            $rows += @($full | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Session controls' = 'Blocks every sign-in'; Counted = 'Yes' } })
            # A browser session that stays matters only in the browser, so a policy for browsers is enough for that.
            $never = @($on | Where-Object {
                (Get-CAInvProperty $_ 'sessionControls.persistentBrowser.isEnabled' $false) -and [string](Get-CAInvProperty $_ 'sessionControls.persistentBrowser.mode' '') -eq 'never' -and
                $_ -in $clientMap.browser -and (Test-AllResources $_) -and (Test-EverySignIn $_)
            })
            $browserCoverage = Get-CAInvUserCoverage -Policies @($never + $full) -Users $holders.Users -Roles $holders.Roles
            # A slice without a policy is open for everyone in it, so the slices count only when there is none.
            $coverage = if ($qualifying.Count -gt 0) { Get-CAInvUserCoverage -Policies @($modern + $full) -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles -Slices $(if ($missing.Count -eq 0) { $slices } else { @() }) }
            # Everything is read and nobody holds one of the roles, or only accounts that are left out on purpose: nothing is missing.
            $left = if ($holders.Unread.Count -eq 0 -and -not ($browserCoverage.Verdict -eq 'Passed' -and $coverage.Verdict -eq 'Passed')) { Get-CAInvUserCoverage -Policies @() -Users $holders.Users -Roles $holders.Roles }
            if ($left -and $left.Total -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary "$(if ($left.Allowed.Count -gt 0) { 'Besides the accounts that are left out on purpose, nobody' } else { 'Nobody' }) actively holds one of these administrator roles, so there is nobody to judge." -PolicyTable $rows -Table $left.ShortRows -Fact $facts -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = $slim; administrators = @($left.Evidence) }) -Fix 'Nothing to fix.'
            }
            # The sign-in frequency is the first question. When that one is not proven to fail, a browser session that stays is.
            if ($browserCoverage.Verdict -eq 'Failed' -and ($unknown.Count -gt 0 -or $coverage.Verdict -ne 'Failed')) {
                $settings['Session, sign-in frequency'] = "$limit hours or less, or Every time"
                $more = if ($never.Count -eq 0) { @{ Fix = (Get-CAInvPolicyFix -Goal 'create a policy that never keeps the browser session of administrators.' -Settings $settings -WatchOut $watch -Link $link) } } else { @{} }
                return Complete-CAInvUserCoverage -Coverage $browserCoverage -Lead 'The browser session of administrators can stay after the browser is closed.' -Expected $expectedAdmins -AffectedObjects $(if ($never.Count -gt 0) { $never } else { $qualifying }) -CountedPolicy $never -PolicyTable $rows -Fact $facts -EvidencePolicy @($withControls + $full) -Goal 'bring the administrators in the table under a policy that never keeps the browser session.' -Link $link -Permission $permission @more
            }
            # An interval that is not known decides only when it can cover every administrator that no other policy covers.
            if ($unknown.Count -gt 0 -and (-not $coverage -or $coverage.Verdict -ne 'Passed')) {
                $either = @($qualifying) + @($unknown)
                $maybePlain = @($either | Where-Object { Test-CAInvPolicyModernClients -Policy $_ })
                $maybeSlices = @(Get-CAInvPolicySlice -Policies $either -ClientApp)
                $maybe = Get-CAInvUserCoverage -Policies @($maybePlain + $full) -Slices $maybeSlices -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
                $maybeRaw = @([pscustomobject]@{ policies = $slim; administrators = @($maybe.Evidence) })
                if ($maybe.Verdict -eq 'Passed' -and $holders.Unread.Count -gt 0) {
                    return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: the holders of $(Format-CAInvCount $holders.Unread.Count 'administrator role') could not be read, and a policy has an interval that this check does not know." -PolicyTable $rows -Table $maybe.ShortRows -MaxRows 60 -Fact $facts -Expected $expectedAdmins -AffectedObjects $unknown -AffectedObjectType ConditionalAccess -Evidence $maybeRaw -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
                }
                if ($maybe.Verdict -eq 'Passed') {
                    $judge = @(Get-CAInvDecidingPolicy -Policies $maybePlain -Slices $maybeSlices -Judge $unknown -Users $holders.Users)
                    # None is needed when only emergency accounts are left, but then no policy proves the limit either.
                    if ($judge.Count -eq 0) { $judge = @($unknown) }
                    return Complete-CAInvIntervalReview -Policy $judge -Lead "administrators have to sign in again within $limit hours" -Limit "$limit hours or less, or Every time" -PolicyTable $rows -Table $maybe.ShortRows -Fact $facts -Expected $expectedAdmins -Evidence $maybeRaw -Link $link
                }
                if ($maybe.Verdict -eq 'Skipped') {
                    return Complete-CAInvUserCoverage -Coverage $maybe -Lead "Not every administrator has a sign-in session of $limit hours or less." -Expected $expectedAdmins -AffectedObjects @($qualifying + $unknown) -PolicyTable $rows -Fact $facts -EvidencePolicy $withControls -Link $link -Permission $permission
                }
            }
        }

        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'limits the sign-in session of administrators' -Plural 'limit the sign-in session of administrators'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy limits administrator sessions to $limit hours at every sign-in. $($finding.Summary)" -Table $finding.Rows -Fact $facts -Expected $expectedAdmins -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $slim -Fix (Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $watch -Link $link)
        }
        if ($qualifying.Count -eq 0) {
            $ready = @($withControls | Where-Object { -not (Test-CAInvPolicyEnabled -Policy $_) -and (Test-WithinLimit $_ $limit) -and (Test-AllResources $_) -and (Test-EverySignIn $_) -and (Test-CAInvPolicyModernClients -Policy $_) } | ForEach-Object displayName)
            $tooLong = @($on | Where-Object { (Get-CAInvProperty $_ 'sessionControls.signInFrequency.isEnabled' $false) -and (Test-KnownInterval $_) -and -not (Test-WithinLimit $_ $limit) -and (Test-AllResources $_) -and (Test-EverySignIn $_) -and (Test-CAInvPolicyModernClients -Policy $_) } | ForEach-Object displayName)
            $fix = if ($ready.Count -eq 0 -and $tooLong.Count -gt 0) {
                Format-CAInvFix -Goal "shorten the sign-in frequency of $(Format-CAInvFixName $tooLong)." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    'Set **Session** > **Sign-in frequency** to the value below and save.'
                    'Check that **Users** includes the administrator roles.'
                ) -Settings ([ordered]@{ 'Sign-in frequency' = "$limit hours or less, or Every time" }) -WatchOut 'Everyone in the policy has to sign in again more often.' -Link $link
            }
            else { Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -Ready $ready -WatchOut $watch -Link $link }
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy that covers all resources limits the sign-in session of administrators to $limit hours or less." -Table $rows -Fact $facts -Expected $expectedAdmins -AffectedObjects $on -AffectedObjectType ConditionalAccess -Evidence $slim -Fix $fix
        }

        # Excluded applications do not disqualify a policy, but they are outside its session limit.
        $excludingApps = @($qualifying | Where-Object { (Get-CAInvPolicyTarget -Policy $_).LeavesOut })
        # The limit does hold on those applications when the policies without an exclusion already cover every administrator.
        if ($excludingApps.Count -gt 0 -and $coverage.Verdict -eq 'Passed') {
            $plainModern = @($modern | Where-Object { $_ -notin $excludingApps })
            $plainMissing = @()
            $plainSlices = @(Get-CAInvPolicySlice -Policies @($qualifying | Where-Object { $_ -notin $excludingApps }) -ClientApp -Missing ([ref]$plainMissing))
            if ((Get-CAInvUserCoverage -Policies @($plainModern + $full) -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles -Slices $(if ($plainMissing.Count -eq 0) { $plainSlices } else { @() })).Verdict -eq 'Passed') { $excludingApps = @() }
        }
        if ($excludingApps.Count -gt 0) { $facts['Excluded applications'] = "$(Format-CAInvCount $excludingApps.Count 'counted policy' 'counted policies') $(if ($excludingApps.Count -eq 1) { 'excludes' } else { 'exclude' }) applications, by name or with a filter. The limit does not hold there." }
        $browserText = if ($browserCoverage.Verdict -eq 'Failed') { "Also missing: a browser session that is never persistent. $($browserCoverage.Count)" } else { '' }

        if ($coverage.Verdict -ne 'Passed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $holders.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            if ($roles.Count -gt 0) { $facts['Roles with uncovered holders'] = "$($roles -join ', ')." }
            if ($browserText -and $coverage.Verdict -eq 'Failed') { $facts['Browser session'] = $browserText }
            $lead = "Not every administrator has a sign-in session of $limit hours or less."
            $more = @{}
            if ($missing.Count -gt 0) {
                # The client apps without a policy within the limit, as the portal names them.
                $openApps = if ($missing -contains 'apps') { 'Mobile apps and desktop clients' } else { 'Browser' }
                $doneApps = if ($missing -contains 'apps') { 'browsers' } else { 'mobile apps and desktop clients' }
                # The policies that are there must limit the session of every administrator alone (A1). Otherwise the normal conclusion and a new policy.
                $half = Get-CAInvUserCoverage -Policies @($qualifying + $full) -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
                if ($half.Verdict -eq 'Passed') {
                    $lead = "Administrator sign-in sessions are limited to $limit hours only for $doneApps."
                    $settings['Conditions'] = "Only **Client apps**: **$openApps**"
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal "also limit the sign-in session of administrators for the other client apps to $limit hours." -Settings $settings -WatchOut $watch -Link $link) }
                }
                else {
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal $createGoal -Settings $settings -WatchOut $watch -Link $link) }
                }
            }
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead $lead -Expected $expectedAdmins -AffectedObjects $qualifying -PolicyTable $rows -Fact $facts -EvidencePolicy $withControls -Goal 'bring the administrators in the table under a policy that already limits their session.' -Link $link -Permission $permission @more
        }
        $evidence = @([pscustomobject]@{ policies = $slim; administrators = @($coverage.Evidence) })
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "Every administrator that could be read has to sign in again within $limit hours. $(Format-CAInvCount $holders.Unread.Count 'administrator role') could not be read." -PolicyTable $rows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -Expected 'The active role assignments can be read.' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
        }
        if ($browserCoverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $browserCoverage -Lead 'The browser session of administrators can stay after the browser is closed.' -Expected $expectedAdmins -AffectedObjects @($never) -PolicyTable $rows -Fact $facts -EvidencePolicy @($withControls + $full) -Link $link -Permission $permission
        }
        if ($coverage.Note) { $facts['Coverage'] = $coverage.Note.Trim() }
        $offText = if ($off -gt 0) { " $(Format-CAInvCount $off 'other policy' 'other policies') with a session control $(if ($off -eq 1) { 'is' } else { 'are' }) not counted." } else { '' }
        $facts.Remove('Not counted')
        Complete-CAInvTest -Passed $true -Summary "Every active holder of the $(Format-CAInvCount $roleMap.Count 'administrator role') has to sign in again within $limit hours and never keeps the browser session.$offText" -Table $rows -UserTable $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Session controls could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
