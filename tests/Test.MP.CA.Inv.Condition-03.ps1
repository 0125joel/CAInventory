function Test-MpCAInvCondition03 {
    [MaesterTest(Id='MP.CA.Inv.Condition-03',Title='Sign-in frequency for administrators',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-session',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $controls = @('signInFrequency', 'persistentBrowser', 'applicationEnforcedRestrictions', 'cloudAppSecurity')
        $withControls = @($policies | Where-Object {
            $policy = $_
            @($controls | Where-Object { Get-CAInvProperty $policy "sessionControls.$_.isEnabled" $false }).Count -gt 0
        })
        $expected = 'An enabled policy for all resources makes every administrator sign in again within 4 hours (24 hours without Entra ID P2).'
        if ($withControls.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No policy sets a session control, so every session lasts as long as the defaults allow.' -Expected $expected
        }
        function Get-SessionText($Policy) {
            $parts = [System.Collections.Generic.List[string]]::new()
            if (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false) {
                if ([string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -eq 'everyTime') { $parts.Add('Sign-in frequency: every time') }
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
        # Only an enabled policy applies its session controls; off and report-only policies are shown but not counted.
        $on = @($withControls | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        $off = $withControls.Count - $on.Count
        $slim = @($withControls | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; state = $_.state; sessionControls = $_.sessionControls } })
        if ($on.Count -eq 0) {
            $rows = @($withControls | Sort-Object displayName | ForEach-Object {
                $row = Get-CAInvPolicyRow -Policy $_
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Session controls' = Get-SessionText $_; Counted = 'No, the policy is not on' }
            })
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy sets a session control, so every session lasts as long as the defaults allow. $(Format-CAInvCount $off 'policy' 'policies') $(if ($off -eq 1) { 'sets' } else { 'set' }) one but $(if ($off -eq 1) { 'is' } else { 'are' }) off or report-only, so $(if ($off -eq 1) { 'it is' } else { 'they are' }) not counted." -Table $rows -Expected $expected -AffectedObjects $withControls -AffectedObjectType ConditionalAccess -Evidence $slim
        }

        # Microsoft Learn gives no number for administrators. The Zero Trust Assessment (21825) decides: at most 4 hours
        # for privileged roles, 24 hours without Entra ID P2. CIS 5.2.2.4 asks for at most 4 hours and never persistent.
        $license = Get-CAInvLicense
        $limit = if ($license.EntraIdP2) { 4 } else { 24 }
        function Test-WithinLimit($Policy) {
            if (-not (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false)) { return $false }
            if ([string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -eq 'everyTime') { return $true }
            $value = [string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.value' '')
            $type = [string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.type' '')
            $number = 0.0
            if (-not [double]::TryParse($value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { return $false }
            if ($type -eq 'hours') { return $number -le $limit }
            if ($type -eq 'days') { return $number * 24 -le $limit }
            $false
        }
        function Test-AllResources($Policy) { @(Get-CAInvProperty $Policy 'conditions.applications.includeApplications' @()) -contains 'All' }
        $requiring = @($on | Where-Object {
            (Test-CAInvPolicyModernClients -Policy $_) -and (Test-AllResources $_) -and (Test-WithinLimit $_) -and -not (Test-CAInvPolicyBlocks -Policy $_)
        })
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        function Get-Counted($Policy) {
            if (-not (Test-CAInvPolicyEnabled -Policy $Policy)) { return 'No, the policy is not on' }
            if (-not (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false)) { return 'No, no sign-in frequency' }
            if (-not (Test-WithinLimit $Policy)) { return "No, longer than $limit hours" }
            if (-not (Test-CAInvPolicyModernClients -Policy $Policy) -or (Test-CAInvPolicyBlocks -Policy $Policy) -or @(Get-CAInvPolicyNarrowing -Policy $Policy).Count -gt 0) { return 'No, only part of the sign-ins' }
            if (-not (Test-AllResources $Policy)) { return 'No, not all resources' }
            'Yes'
        }
        $rows = @($withControls | Sort-Object @{ Expression = { -not (Test-CAInvPolicyEnabled -Policy $_) } }, displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Session controls' = Get-SessionText $_; Counted = Get-Counted $_ }
        })
        $expectedAdmins = "Every enabled user who actively holds one of these roles gets a sign-in frequency of $limit hours or less from an enabled policy for all resources (Microsoft Zero Trust Assessment, test 21825). Only emergency accounts and Directory Synchronization Accounts may be left out."
        $offText = if ($off -gt 0) { " $(Format-CAInvCount $off 'other policy' 'other policies') $(if ($off -eq 1) { 'sets' } else { 'set' }) a session control but $(if ($off -eq 1) { 'is' } else { 'are' }) off or report-only, so $(if ($off -eq 1) { 'it is' } else { 'they are' }) not counted." } else { '' }
        $affected = @($qualifying + $narrowed)

        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'limits the sign-in session of administrators' -Plural 'limit the sign-in session of administrators'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy limits the sign-in session of administrators to $limit hours or less at every sign-in. $($finding.Summary)$offText" -Table $finding.Rows -Expected $expectedAdmins -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $slim
        }
        if ($qualifying.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy that covers all resources limits the sign-in session of administrators to $limit hours or less.$offText" -Table $rows -Expected $expectedAdmins -AffectedObjects $on -AffectedObjectType ConditionalAccess -Evidence $slim
        }

        # Excluded applications do not disqualify a policy, but they are outside its session limit.
        $excludingApps = @($qualifying | Where-Object { @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @()).Count -gt 0 })
        $appText = if ($excludingApps.Count -gt 0) { " $(Format-CAInvCount $excludingApps.Count 'counted policy' 'counted policies') $(if ($excludingApps.Count -eq 1) { 'excludes' } else { 'exclude' }) applications." } else { '' }
        $persistent = @($qualifying | Where-Object { [string](Get-CAInvProperty $_ 'sessionControls.persistentBrowser.mode' '') -eq 'never' -and (Get-CAInvProperty $_ 'sessionControls.persistentBrowser.isEnabled' $false) })
        $cisText = if ($persistent.Count -eq 0) { ' CIS also asks for a browser session that is never persistent for administrators; no counted policy sets that.' } else { '' }

        $roleConfig = Read-CAInvConfig -Name 'admin-roles'
        $roleIds = Get-CAInvProperty -InputObject $roleConfig -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
        $roleMap = [ordered]@{}
        foreach ($property in @($roleIds.PSObject.Properties)) { $roleMap[[string]$property.Value] = [string]$property.Name }
        if ($roleMap.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'Role list not read' -Summary 'The administrator roles in config/admin-roles.json could not be read.' }
        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
        $unreadText = if ($holders.Unread.Count -gt 0) { " The active holders of $(Format-CAInvCount $holders.Unread.Count 'administrator role') could not be read, so it is not known whether they are covered: $($holders.Unread -join ', ')." } else { '' }
        if ($coverage.Verdict -ne 'Passed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $holders.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            $roleText = if ($roles.Count -gt 0) { " Roles with uncovered holders: $($roles -join ', ')." } else { '' }
            $coverage.Summary = "$($coverage.Summary)$roleText$unreadText$appText$(if ($coverage.Verdict -eq 'Failed') { $cisText })"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead "Not every administrator has a sign-in session of $limit hours or less." -Expected $expectedAdmins -AffectedObjects $qualifying
        }
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Every administrator that could be read has to sign in again within $limit hours.$unreadText" -Table $coverage.Rows -Expected 'The active role assignments can be read (roleManagement/directory/roleAssignmentScheduleInstances, permission RoleManagement.Read.Directory).' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $slim
        }
        Complete-CAInvTest -Passed $true -Summary "Every active holder of the $(Format-CAInvCount $roleMap.Count 'administrator role') has to sign in again within $limit hours, through $(Format-CAInvCount $qualifying.Count 'enabled policy' 'enabled policies').$appText$cisText$($coverage.Note)$offText" -Table $rows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $slim
    }
    catch { Complete-CAInvTest -Investigate -Summary "Session controls could not be read: $($_.Exception.Message)" }
}
