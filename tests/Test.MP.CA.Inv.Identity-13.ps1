function Test-MpCAInvIdentity13 {
    [MaesterTest(Id='MP.CA.Inv.Identity-13',Title='Protected actions on CA management',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='T1556.009',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    $link = [ordered]@{ 'Add, test or remove protected actions' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-add' }
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP1) { return Complete-CAInvTest -Skipped -Summary 'Protected actions need Entra ID P1, and your tenant does not have it.' -Fix 'Nothing to fix without a license: protected actions need Microsoft Entra ID P1.' }
        $actions = @(Read-CAInvGraph -Uri 'roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?$select=id,actionVerb,authenticationContextId,isAuthenticationContextSettable' -ApiVersion beta)
        $caActions = @($actions | Where-Object { $_.id -match 'conditionalAccessPolicies' })
        $settable = @($caActions | Where-Object { $_.isAuthenticationContextSettable -eq $true })
        if ($caActions.Count -eq 0 -or $settable.Count -eq 0) { throw 'No attachable CA resource actions returned; API shape or access may have changed.' }
        # Who can change the authentication context of a protected action can take the protection away first.
        $contextIds = @('patch', 'post', 'delete' | ForEach-Object { "microsoft.directory-resourceNamespaces-resourceActions-authenticationContext-update-$_" })
        $contextActions = @($actions | Where-Object { $_.id -in $contextIds -and $_.isAuthenticationContextSettable -eq $true })
        $locations = @($actions | Where-Object { $_.id -match 'namedLocations' -and $_.isAuthenticationContextSettable -eq $true })
        $deciding = @($settable) + @($contextActions)
        $unprotected = @($deciding | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) })
        $expected = 'Every permission that changes Conditional Access policies, or the protection itself, has an authentication context. A policy that is on for that context asks everyone who holds the permission for more than plain MFA.'
        $facts = [ordered]@{}
        if (@($locations | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) }).Count -gt 0) { $facts['Not judged'] = 'Changes to named locations need no extra verification either.' }

        $used = @(@($deciding) + @($locations) | ForEach-Object { [string]$_.authenticationContextId } | Where-Object { $_ } | Sort-Object -Unique)
        $contextName = @{}
        if ($used.Count -gt 0) {
            try {
                foreach ($reference in @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationContextClassReferences' -ApiVersion v1.0)) {
                    $name = [string](Get-CAInvProperty -InputObject $reference -Path 'displayName' -Default '')
                    if ($name) { $contextName[[string]$reference.id] = "$($reference.id) ($name)" }
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                Write-Verbose "Authentication context names could not be read: $($_.Exception.Message)"
            }
        }
        foreach ($id in $used) { if (-not $contextName.ContainsKey($id)) { $contextName[$id] = $id } }
        # The portal lists permissions, and Graph an action per HTTP method: 'x-basic-update-patch' is 'x/basic/update'.
        function Get-PermissionName($Action) { ([string]$Action.id -replace '-(patch|post|delete|put)$') -replace '-', '/' }
        function Get-ActionRow($Actions, $Results) {
            foreach ($group in @($Actions | Group-Object { "$(Get-PermissionName $_)|$($_.authenticationContextId)|$($Results[[string]$_.id])" })) {
                $action = $group.Group[0]
                $context = [string]$action.authenticationContextId
                [pscustomobject]@{ Permission = Get-PermissionName $action; 'Authentication context' = $(if ($context) { $contextName[$context] } else { 'None' }); Result = $Results[[string]$action.id] }
            }
        }
        $results = @{}
        foreach ($action in $locations) { $results[[string]$action.id] = 'Not judged' }
        $toPermission = 'Go to **Entra ID** > **Roles & admins** > **Protected actions** > **Add protected actions**, choose the context and select the permissions that the table marks as Failed.'
        $settings = [ordered]@{
            'Users, include'   = 'All users, or a group with everyone who can change policies'
            'Users, exclude'   = 'Emergency accounts'
            'Target resources' = 'Authentication context: the context of step 1'
            'Conditions'       = 'None'
            'Grant'            = 'Require authentication strength: Phishing-resistant MFA'
        }

        if ($unprotected.Count -gt 0) {
            foreach ($action in $deciding) { $results[[string]$action.id] = if ($action -in $unprotected) { 'Failed' } else { 'Has a context, not checked further' } }
            $open = @($unprotected | ForEach-Object { Get-PermissionName $_ } | Sort-Object -Unique).Count
            $total = @($deciding | ForEach-Object { Get-PermissionName $_ } | Sort-Object -Unique).Count
            $mine = @($deciding | ForEach-Object { [string]$_.authenticationContextId } | Where-Object { $_ } | Sort-Object -Unique)
            $onlyProtection = @($unprotected | Where-Object { $_.id -notin $contextIds }).Count -eq 0
            $summary = "$open of $(Format-CAInvCount $total 'permission') to change Conditional Access or its protection $(if ($open -eq 1) { 'needs' } else { 'need' }) no extra verification.$(if ($onlyProtection) { ' Whoever holds it can take the protection of the other permissions away first.' } else { ' A stolen administrator session is enough to change or remove a policy.' })"
            $fix = if ($mine.Count -gt 0) {
                Format-CAInvFix -Goal "protect the other permissions with a context you already use: $(Format-CAInvFixName @($mine | ForEach-Object { $contextName[$_] }))." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and check that a policy for this context is **On**.'
                    $toPermission
                    'Run the test again: it then also checks what the policy asks and whom it covers.'
                ) -Link $link
            }
            else {
                Format-CAInvFix -Goal 'require phishing-resistant MFA at the moment someone changes Conditional Access. Keep this order.' -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Authentication context** and create a context, with **Publish to apps** selected.'
                    'Create a Conditional Access policy with the values in the table below.'
                    'Check that everyone who can change policies has a phishing-resistant method (`MP.CA.Inv.Auth-12`), then set the policy to **On**.'
                    $toPermission
                ) -Settings $settings -WatchOut @(
                    'With a policy that is off or in Report-only, administrators get a sign-in prompt that they can never satisfy.'
                    'A policy on directory roles does not reach someone with a custom role or a role on an administrative unit. Include all users or a group.'
                ) -Link $link
            }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table (@(Get-ActionRow $deciding $results) + @(Get-ActionRow $locations $results)) -Fact $facts -Expected $expected -Evidence (@($deciding) + @($locations)) -Fix $fix
        }

        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 | Where-Object { $_ })
        $strength = Get-CAInvStrongerStrength -Policies @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @() | Where-Object { $_ -in $used }).Count -gt 0
            })
        $failed = [System.Collections.Generic.List[string]]::new()
        $skipped = [System.Collections.Generic.List[string]]::new()
        $judge = [System.Collections.Generic.List[string]]::new()
        if ($contextActions.Count -lt $contextIds.Count) { $skipped.Add('Microsoft Graph did not return every action that changes the authentication context of a protected action, so these could not all be checked.') }
        $policyIds = @('basic-update-patch', 'create-post', 'delete-delete' | ForEach-Object { "microsoft.directory-conditionalAccessPolicies-$_" })
        if (@($policyIds | Where-Object { $_ -notin @($settable.id) }).Count -gt 0) { $skipped.Add('Microsoft Graph did not return every action that creates, updates or deletes a Conditional Access policy as one that can have an authentication context, so these could not all be checked.') }
        $catalog = $null
        $holders = @{}
        $gapRows = [System.Collections.Generic.List[object]]::new()
        $policyRows = [System.Collections.Generic.List[object]]::new()
        $steps = [System.Collections.Generic.List[string]]::new()
        $notes = [System.Collections.Generic.List[string]]::new()
        $create = $false
        # A step that puts a phishing-resistant requirement into effect can lock out whoever has no such method.
        $enforces = $false
        $skipCoverage = [System.Collections.Generic.List[object]]::new()
        $coverageReasons = [System.Collections.Generic.List[string]]::new()
        $allPolicies = [System.Collections.Generic.List[object]]::new()
        $counted = [System.Collections.Generic.List[object]]::new()
        foreach ($context in @($deciding | ForEach-Object { [string]$_.authenticationContextId } | Sort-Object -Unique)) {
            $label = $contextName[$context]
            $here = @($deciding | Where-Object { [string]$_.authenticationContextId -eq $context })
            $found = Get-CAInvContextPolicy -Context $context -Policies $policies -Strength $strength
            $usable = @($found.Proven) + @($found.Judge) + @($found.Unread)
            foreach ($policy in $usable) { if ($policy -notin $counted) { $counted.Add($policy) } }
            foreach ($policy in @($found.Enabled) + @($found.Inactive)) {
                if ($policy -notin $allPolicies) { $allPolicies.Add($policy) }
                $row = Get-CAInvPolicyRow -Policy $policy
                $verdict = if ($policy -in $found.Inactive) { "No, $($row.State.ToLowerInvariant())" }
                    elseif ($policy -in $found.Proven) { 'Yes' }
                    elseif ($policy -in $found.Judge) { 'To judge, the device filter' }
                    elseif ($policy -in $found.Unread) { 'Unknown, the strength could not be read' }
                    elseif ($policy -in $found.Narrowed) { "No, narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Label) -join ', ')" }
                    else { 'No, not more than plain MFA' }
                $policyRows.Add([pscustomobject]@{ 'Authentication context' = $label; Policy = $row.Policy; State = $row.State; Asks = Get-CAInvPolicyRequiresText -Policy $policy; Counted = $verdict })
            }
            $result = @{}
            if ($found.Enabled.Count -eq 0) {
                $failed.Add("No policy that is on uses the context $label.")
                $result = @{ policy = 'Failed'; context = 'Failed' }
                $enforces = $true
                $whole = @($found.Inactive | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
                if ($found.Inactive.Count -gt 0 -and $whole.Count -eq 0) {
                    $create = $true
                    $steps.Add("Leave $(Format-CAInvFixName @($found.Inactive | ForEach-Object displayName)) as $(if ($found.Inactive.Count -eq 1) { 'it is: it has' } else { 'they are: they have' }) a condition. Create a policy for the context $(Format-CAInvFixName $label) with the values in the table below, without the condition, and set it to **On**.")
                }
                elseif ($whole.Count -gt 0) { $steps.Add("Open $(Format-CAInvFixName @($whole | ForEach-Object displayName)), let it require the strength **Phishing-resistant MFA**, and set it to **On**.") }
                else { $create = $true; $steps.Add("Create a Conditional Access policy for the context $(Format-CAInvFixName $label) with the values in the table below, and set it to **On**.") }
            }
            elseif ($usable.Count -eq 0) {
                $failed.Add("The policies for the context $label ask for no extra verification at every sign-in.")
                $result = @{ policy = 'Failed'; context = 'Failed' }
                $enforces = $true
                if ($found.Narrowed.Count -gt 0) {
                    $create = $true
                    $steps.Add("Leave $(Format-CAInvFixName @($found.Narrowed | ForEach-Object displayName)) as it is. Create a second policy for the context $(Format-CAInvFixName $label) with the values in the table below, without the condition, and set it to **On**.")
                }
                else { $steps.Add("Open $(Format-CAInvFixName @($found.Enabled | ForEach-Object displayName)) and change the grant control to **Require authentication strength** > **Phishing-resistant MFA**.") }
            }
            else {
                foreach ($group in 'policy', 'context') {
                    $mine = @($here | Where-Object { ($_.id -in $contextIds) -eq ($group -eq 'context') })
                    if ($mine.Count -eq 0) { continue }
                    try {
                        if (-not $catalog) { $catalog = Get-CAInvRoleCatalog }
                        if ($catalog.Error) {
                            $skipped.Add("The role definitions could not be read ($($catalog.Error)), so it is not known who can change Conditional Access.")
                            $result[$group] = 'Not measured'
                            continue
                        }
                        if (-not $holders.ContainsKey($group)) { $holders[$group] = Get-CAInvProtectedActionHolder -Group $group -Catalog $catalog -IncludeEligible }
                        $people = $holders[$group]
                        $measured = Get-CAInvContextCoverage -Policy $found -Holders $people
                    }
                    catch {
                        if (-not (Test-CAInvReadError $_)) { throw }
                        $skipped.Add("Who is covered for the context $label could not be measured: $($_.Exception.Message)")
                        $result[$group] = 'Not measured'
                        continue
                    }
                    $what = if ($group -eq 'context') { 'the protection' } else { 'policies' }
                    $unread = @(@($people.Unread) + @($catalog.Unlisted) | Where-Object { $_ } | Sort-Object -Unique)
                    if ($unread.Count -gt 0) { $skipped.Add("It could not be read who holds, or what is in, these roles: $($unread -join ', ').") }
                    $result[$group] = switch ($measured.Verdict) {
                        'Failed' {
                            $failed.Add("$(Format-CAInvCount $measured.Coverage.Uncovered.Count 'user') can change $what without extra verification.")
                            $enforces = $true
                            foreach ($step in @(Get-CAInvCoverageStep -Coverage $measured.Coverage -Policies $usable -Permission $permission)) { $steps.Add($step) }
                            foreach ($note in @(Get-CAInvCoverageWatchOut -Coverage $measured.Coverage -WithStep)) { $notes.Add($note) }
                            'Failed'
                        }
                        'Skipped' {
                            if ($found.Unread.Count -gt 0 -and $strength.Error) { $skipped.Add("The authentication strengths could not be read ($($strength.Error)), so it is not known whether the strength for the context $label counts.") }
                            elseif ($measured.Coverage.Total -eq 0) {
                                $reason = if ($measured.Coverage.Allowed.Count -gt 0) { "Nobody is left to judge who can change $what. $($measured.Coverage.Count)" } else { "Nobody was found who can change $what." }
                                $skipped.Add($reason); $coverageReasons.Add($reason); $skipCoverage.Add($measured.Coverage)
                            }
                            else {
                                $reason = "For some users it is not known whether the context $label covers them; the table says why."
                                $skipped.Add($reason)
                                if ($measured.Coverage.Verdict -eq 'Skipped') { $coverageReasons.Add($reason); $skipCoverage.Add($measured.Coverage) }
                            }
                            'Not measured'
                        }
                        'Investigate' { $judge.Add("Some people who can change $what are covered only through a device filter that a person must judge."); 'Investigate' }
                        default { $(if ($unread.Count -gt 0) { 'Not measured' } else { 'Passed' }) }
                    }
                    if ($measured.Verdict -ne 'Passed') {
                        foreach ($item in @($measured.Coverage.ShortRows)) {
                            # With a device filter to judge, the proven policies alone leave these users open.
                            $toJudge = $measured.Verdict -eq 'Investigate' -and $item.Result -eq 'Not covered'
                            $gapRows.Add([pscustomobject]@{ User = $item.User; Roles = [string](Get-CAInvProperty -InputObject $item -Path 'Roles' -Default ''); 'Can change' = $what; Result = $(if ($toJudge) { 'To judge: device filter' } else { $item.Result }); Why = $(if ($toJudge) { 'Covered only through a device filter' } else { $item.Why }) })
                        }
                    }
                }
            }
            foreach ($action in $here) { $results[[string]$action.id] = $result[$(if ($action.id -in $contextIds) { 'context' } else { 'policy' })] }
        }

        $actionRows = (@(Get-ActionRow $deciding $results) + @(Get-ActionRow $locations $results))
        $evidence = @([pscustomobject]@{ actions = @(@($deciding) + @($locations)); policies = @(Get-CAInvPolicyEvidence $allPolicies.ToArray()) })
        $common = @{ PolicyTable = $actionRows; Table = $policyRows.ToArray(); UserTable = $gapRows.ToArray(); MaxRows = 60; Fact = $facts; Evidence = $evidence }
        $reasons = @($skipped | Select-Object -Unique)
        if ($failed.Count -gt 0) {
            if ($reasons.Count -gt 0) { $facts['Not checked'] = $reasons -join ' ' }
            $bad = @($deciding | Where-Object { $results[[string]$_.id] -eq 'Failed' } | ForEach-Object { Get-PermissionName $_ } | Sort-Object -Unique).Count
            $total = @($deciding | ForEach-Object { Get-PermissionName $_ } | Sort-Object -Unique).Count
            if ($enforces) { $steps.Insert(0, 'Check first that everyone who changes policies has a phishing-resistant method (`MP.CA.Inv.Auth-12`), and keep your emergency accounts excluded from the policy.') }
            $fix = Format-CAInvFix -Goal 'let the policies behind the protected actions ask everyone for phishing-resistant MFA.' -Steps @($steps | Select-Object -Unique | Where-Object { $steps.Count -le 6 -or $_ -notlike 'Use ?*What If*' }) -Settings $(if ($create) { $settings['Target resources'] = 'Authentication context: the context that the step names'; $settings }) -WatchOut @($notes | Select-Object -Unique) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$bad of $(Format-CAInvCount $total 'permission') to change Conditional Access or its protection $(if ($bad -eq 1) { 'is' } else { 'are' }) not protected for everyone. $(@($failed | Select-Object -Unique)[0])" -Expected $expected -AffectedObjects $counted.ToArray() -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($reasons.Count -gt 0) {
            if ($reasons.Count -gt 1) { $facts['Also not judged'] = @($reasons | Select-Object -Skip 1) -join ' ' }
            # When every reason is about users who could not be judged, the fix names what is missing for them.
            $fix = if (@($reasons | Where-Object { $_ -notin $coverageReasons }).Count -eq 0) {
                # First the one with something to do: a possible emergency account, then users who are not known. With nobody to judge there is nothing to fix.
                Get-CAInvCoverageSkipFix -Coverage @($skipCoverage | Sort-Object { $_.Uncovered.Count -eq 0 }, { $_.Total -eq 0 } -Stable)[0] -Permission $permission
            }
            else { Get-CAInvReadFix -Permission $permission }
            return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured. $($reasons[0])" -Fix $fix @common
        }
        if ($judge.Count -gt 0) {
            $filters = @($allPolicies | Where-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.devices.deviceFilter.rule' -Default '' })
            $facts['Device filter'] = @($filters | ForEach-Object { "'$($_.displayName)' $(Get-CAInvProperty -InputObject $_ -Path 'conditions.devices.deviceFilter.mode' -Default ''): $(Get-CAInvProperty -InputObject $_ -Path 'conditions.devices.deviceFilter.rule' -Default '')" }) -join '; '
            $fix = Format-CAInvFix -Goal "check the device filter of $(Format-CAInvFixName @($filters | ForEach-Object displayName))." -Steps @(
                'Are all devices that the filter leaves out ones you trust for changing Conditional Access, such as privileged access workstations? Then there is nothing to fix.'
                'If not, change the rule, or require the strength **Phishing-resistant MFA** for the same context.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary $judge[0] -Expected $expected -AffectedObjects $counted.ToArray() -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary 'Everyone who can change Conditional Access or its protection needs extra verification to do so.' -AffectedObjects $counted.ToArray() -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "The protected actions could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
