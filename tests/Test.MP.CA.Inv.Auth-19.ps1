function Test-MpCAInvAuth19 {
    [MaesterTest(Id='MP.CA.Inv.Auth-19',Title='Phishing-resistant MFA enforced for administrators',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre=('T1078.004','T1111'),Control='cis-m365:5.2.2.5',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All'
    try {
        $roleConfig = Read-CAInvConfig -Name 'admin-roles'
        $roleIds = Get-CAInvProperty -InputObject $roleConfig -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
        $roleMap = [ordered]@{}
        foreach ($property in @($roleIds.PSObject.Properties)) { $roleMap[[string]$property.Value] = [string]$property.Name }
        if ($roleMap.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'The administrator roles in config/admin-roles.json could not be read.' -Fix 'Nothing to fix in your tenant: a file of the pack is missing or damaged. Install the pack again.' }

        # A mode counts as phishing-resistant only when every method that uses it has weight 5. Anything the map
        # does not know, such as 'password' or a mode added later, fails closed.
        $methods = @((Read-CAInvConfig -Name 'method-strength-map').methods.PSObject.Properties.Value)
        $strongModes = @($methods | Where-Object { $_.weight -eq 5 -and $_.modes } | ForEach-Object { $_.modes } | Sort-Object -Unique)
        $weakModes = @($methods | Where-Object { $_.weight -lt 5 -and $_.modes } | ForEach-Object { $_.modes })
        $strongModes = @($strongModes | Where-Object { $_ -notin $weakModes })

        $builtInPhishingResistant = '00000000-0000-0000-0000-000000000004'
        $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0)
        $strengthIds = @($builtInPhishingResistant) + @(foreach ($strength in $strengths) {
            $combinations = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @())
            if ($combinations.Count -eq 0) { continue }
            # A combination such as 'password,hardwareOath' lists every factor; one weak factor makes it phishable.
            $weak = @($combinations | Where-Object { @(([string]$_ -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -notin $strongModes }).Count -gt 0 })
            if ($weak.Count -eq 0) { [string]$strength.id }
        })

        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # A policy for browsers or for apps counts together with one for the other, through the slices (E09). Legacy clients only never count.
        $legacyIds = @($policies | Where-Object {
                $types = @(Get-CAInvProperty -InputObject $_ -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
                $types.Count -gt 0 -and 'all' -notin $types -and 'browser' -notin $types -and 'mobileAppsAndDesktopClients' -notin $types
            } | ForEach-Object { [string]$_.id })
        $requiring = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and [string]$_.id -notin $legacyIds -and
                (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds) -and
                (Get-CAInvPolicyTarget -Policy $_).All -and -not (Get-CAInvPolicyTarget -Policy $_).LeavesOut
            })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter: every active holder of these roles must end up covered.
        $qualifying = @($requiring | Where-Object { (Test-CAInvPolicyModernClients -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $sliced = @($requiring | Where-Object { -not (Test-CAInvPolicyModernClients -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying -and $_ -notin $sliced })
        $pool = @($qualifying) + @($sliced)
        $missing = @()
        $slices = @(Get-CAInvPolicySlice -Policies $pool -ClientApp -Missing ([ref]$missing))
        $expected = 'Every active holder of these roles is covered by a policy that is on, requires a phishing-resistant authentication strength for all resources, and has no condition that narrows it. Only emergency accounts and Directory Synchronization Accounts may be left out.'

        # Every policy that asks for a phishing-resistant strength, also as one of several options, with the reason it does not count.
        $near = @($policies | Where-Object {
                [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '') -in $strengthIds -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All'
            } | Sort-Object { [string]$_.displayName })
        $ready = [System.Collections.Generic.List[string]]::new()
        $policyRows = @(foreach ($policy in $near) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $reasons = @(
                    if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { $row.State.ToLowerInvariant() }
                    if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy -PhishingResistant -StrengthIds $strengthIds)) { 'another control is enough' }
                    if ((Get-CAInvPolicyTarget -Policy $policy).LeavesOut) { 'excludes resources' }
                    $labels = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow ClientApps | ForEach-Object Label)
                    if ($labels.Count -gt 0) { "narrowed by $($labels -join ', ')" }
                    elseif ([string]$policy.id -in $legacyIds) { 'legacy clients only' }
                )
                # A report-only policy for one client app alone is not ready to switch on: the other client apps would stay open (A2).
                if ($reasons.Count -eq 1 -and -not (Test-CAInvPolicyEnabled -Policy $policy) -and (Test-CAInvPolicyModernClients -Policy $policy)) { $ready.Add([string]$policy.displayName) }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($reasons.Count -eq 0) { if (Test-CAInvPolicyModernClients -Policy $policy) { 'Yes' } else { if ('browser' -in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.clientAppTypes' -Default @())) { 'Yes, for browsers' } else { 'Yes, for mobile apps and desktop clients' } } } else { "No, $($reasons -join '; ')" }) }
            })
        $link = [ordered]@{ 'Require phishing-resistant MFA for administrators' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa' }
        $methodNote = 'An administrator without a passkey, Windows Hello for Business or a certificate is locked out. `MP.CA.Inv.Auth-12` shows who has none.'

        if ($pool.Count -eq 0) {
            # The gap is proven without the administrators. They are read only to show whom it is about.
            $facts = [ordered]@{}
            $coverage = $null
            try {
                $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap -IncludeBlocked
                if ($holders.Unread.Count -gt 0) { $facts['Not read'] = "The holders of $($holders.Unread -join ', ')." }
                if (@($holders.Users).Count -gt 0) { $coverage = Get-CAInvUserCoverage -Policies @() -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $facts['Not read'] = "The administrators: $($_.Exception.Message)"
            }
            $summary = if ($narrowed.Count -gt 0) { 'Phishing-resistant MFA is required for only part of the sign-ins.' } else { 'No policy that is on requires phishing-resistant MFA for administrators on all resources.' }
            if ($coverage -and $coverage.Uncovered.Count -gt 0) { $summary += " $(Format-CAInvCount $coverage.Uncovered.Count 'administrator') can sign in with a weaker method." }
            $notes = @($methodNote) + @(Get-CAInvCoverageWatchOut -Coverage $coverage)
            $settings = [ordered]@{
                'Users, include'   = "Directory roles: $(@($roleMap.Values | Sort-Object) -join ', ')"
                'Users, exclude'   = 'Emergency accounts'
                'Target resources' = 'All resources, without exclusions'
                'Conditions'       = 'None'
                'Grant'            = 'Require authentication strength: Phishing-resistant MFA'
            }
            # The roles are named when there is no table of administrators that shows them.
            $roleCheck = if ($coverage) { 'Check that it includes the roles in the table.' } else { "Check that it includes these roles: $(@($roleMap.Values | Sort-Object) -join ', ')." }
            $fix = if ($ready.Count -gt 0) {
                Format-CAInvFix -Goal "switch on a policy you already have: $(Format-CAInvFixName $ready)." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    $roleCheck
                    'Set it to **Report-only** if it is off, and use **Policy impact** to see which administrators would be stopped.'
                    'Set the policy to **On**.'
                ) -WatchOut $notes -Link $link
            }
            elseif ($narrowed.Count -gt 0) {
                Get-CAInvPolicyFix -Goal 'create a second policy that requires phishing-resistant MFA for administrators on every sign-in.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $notes -Link $link
            }
            else {
                Format-CAInvFix -Goal 'create a policy that requires phishing-resistant MFA for administrators.' -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values below.'
                    'Leave the policy in **Report-only** and use **Policy impact** to see which administrators would be stopped.'
                    'Set the policy to **On**.'
                ) -Settings $settings -WatchOut $notes -Link $link
            }
            $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $near); administrators = @(if ($coverage) { $coverage.Evidence | Select-Object *, @{ Name = 'Roles'; Expression = { $holders.Roles[$_.Id] } } }) })
            return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $(if ($coverage) { $coverage.ShortRows }) -MaxRows 60 -Fact $facts -Expected $expected -AffectedObjects $near -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }

        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap -IncludeBlocked
        # A slice without a policy is open for everyone in it, so the slices count only when there is none.
        # Whoever a policy blocks at every sign-in is covered too. Such a policy is never one to add users to.
        $full = @(Get-CAInvFullBlockPolicy -Policies $policies)
        $policyRows += @($full | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = 'Yes, blocks every sign-in' } })
        $near = @($near + $full)
        $coverage = Get-CAInvUserCoverage -Policies @($qualifying + $full) -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles -Slices $(if ($missing.Count -eq 0) { $slices } else { @() })
        $facts = [ordered]@{}
        if ($holders.Unread.Count -gt 0) { $facts['Not read'] = "The holders of $($holders.Unread -join ', '), so it is not known whether they are covered." }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $near); administrators = @($coverage.Evidence | Select-Object *, @{ Name = 'Roles'; Expression = { $holders.Roles[$_.Id] } }) })
        $common = @{ PolicyTable = $policyRows; Table = $coverage.ShortRows; MaxRows = 60; Fact = $facts; Evidence = $evidence }
        # Without an administrator the policy still has to be there, for browsers and for apps.
        $halfOnly = $coverage.Total -eq 0 -and $missing.Count -gt 0 -and $holders.Unread.Count -eq 0
        if ($coverage.Verdict -eq 'Failed' -or $halfOnly) {
            $goal = 'bring the administrators in the table under a policy that already requires phishing-resistant MFA.'
            $summary = "Not every administrator needs phishing-resistant MFA. $($coverage.Count)"
            $fix = if ($missing.Count -gt 0) {
                # The client apps without any policy, as the portal names them.
                $openApps = if ($missing -contains 'apps') { 'Mobile apps and desktop clients' } else { 'Browser' }
                $doneApps = if ($missing -contains 'apps') { 'browsers' } else { 'mobile apps and desktop clients' }
                # The half that is there must cover every administrator alone (A1). Otherwise a new policy for all client apps is the step.
                $half = Get-CAInvUserCoverage -Policies @($pool + $full) -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
                # A policy that is on and asks for the strength, but that only an excluded app keeps away from the open client apps (A5).
                $missingType = if ($missing -contains 'apps') { 'mobileAppsAndDesktopClients' } else { 'browser' }
                $excludedOnly = @($near | Where-Object {
                        $types = @(Get-CAInvProperty -InputObject $_ -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
                        (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds) -and
                        ($missingType -in $types -or 'all' -in $types) -and (Get-CAInvPolicyTarget -Policy $_).LeavesOut -and
                        @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps).Count -eq 0
                    })
                if (($half.Verdict -eq 'Passed' -or $halfOnly) -and $excludedOnly.Count -eq 0) { $summary = "Administrators need phishing-resistant MFA only for $doneApps. $($coverage.Count)" }
                if ($half.Verdict -eq 'Passed' -or $halfOnly) {
                    Get-CAInvPolicyFix -Goal 'also require phishing-resistant MFA for the other client apps.' -Settings ([ordered]@{
                            'Users, include' = "Directory roles: $(@($roleMap.Values | Sort-Object) -join ', ')"
                            'Users, exclude' = 'Emergency accounts'
                            'Target resources' = '**All resources**, without exclusions'
                            'Client apps' = "**$openApps**"
                            'Grant' = '**Require authentication strength**: Phishing-resistant MFA'
                        }) -WatchOut $methodNote -Link $link
                }
                else {
                    # The half does not cover everyone: a new policy for all client apps, without a client-app condition.
                    Get-CAInvPolicyFix -Goal 'create a policy that requires phishing-resistant MFA for administrators.' -Settings ([ordered]@{
                            'Users, include'   = "Directory roles: $(@($roleMap.Values | Sort-Object) -join ', ')"
                            'Users, exclude'   = 'Emergency accounts'
                            'Target resources' = 'All resources, without exclusions'
                            'Conditions'       = 'None'
                            'Grant'            = 'Require authentication strength: Phishing-resistant MFA'
                        }) -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $methodNote -Link $link
                }
            }
            else { Format-CAInvFix -Goal $goal -Steps @(Get-CAInvCoverageStep -Coverage $coverage -Policies $pool -Permission $permission) -WatchOut (@($methodNote) + @(Get-CAInvCoverageWatchOut -Coverage $coverage -WithStep)) -Link $link }
            return Complete-CAInvTest -Passed $false -Summary $summary -Expected $expected -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: the holders of $(Format-CAInvCount $holders.Unread.Count 'administrator role') could not be read. $($coverage.Count)" -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($coverage.Verdict -ne 'Passed') {
            # Nobody actively holds one of these roles: there is no administrator to judge, so nothing is missing (Passed).
            if ($coverage.Total -eq 0) {
                $summary = if ($coverage.Allowed.Count -gt 0) { "Besides the accounts that are left out on purpose, nobody actively holds one of these administrator roles. $($coverage.Count)" }
                    else { 'Nobody actively holds one of these administrator roles, so there is nobody to judge.' }
                return Complete-CAInvTest -Passed $true -Summary $summary -Fix 'Nothing to fix.' @common
            }
            $summary = "Not measured: for $(Format-CAInvCount ($coverage.Unknown.Count + $coverage.Uncovered.Count) 'administrator') the table says what is missing or could not be read. $($coverage.Count)"
            return Complete-CAInvTest -Investigate -Undecided -Summary $summary -Fix (Get-CAInvCoverageSkipFix -Coverage $coverage -Permission $permission) @common
        }
        $facts['Not judged'] = 'Administrators who can only activate a role (eligible) are not counted until they are active, as Conditional Access sees them.'
        Complete-CAInvTest -Passed $true -Summary "Every administrator needs phishing-resistant MFA for all resources. $($coverage.Count)" -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Phishing-resistant MFA for administrators could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies, authentication strengths and role list can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
