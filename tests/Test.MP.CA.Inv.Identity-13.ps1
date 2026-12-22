function Test-MpCAInvIdentity13 {
    [MaesterTest(Id='MP.CA.Inv.Identity-13',Title='Protected actions on CA management',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='T1556.009',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP1) { return Complete-CAInvTest -Skipped -Summary 'Protected actions need Entra ID P1, and your tenant does not have it.' }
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
        $locationText = if (@($locations | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) }).Count -gt 0) { ' Changes to named locations need no extra verification either; that is shown but not judged.' } else { '' }
        $expected = 'Every action that creates, updates or deletes a Conditional Access policy, or changes the authentication context of a protected action, has an authentication context. An enabled Conditional Access policy for that context asks for passwordless or phishing-resistant MFA, a sign-in frequency of every time or shorter than 90 days, a managed device or a block, and covers everyone who can perform the action, apart from emergency accounts. Set the context under Protected actions in Entra.'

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
        function Get-ActionRow($Action, $Result, $Policies, $Asks) {
            $context = [string]$Action.authenticationContextId
            [pscustomobject]@{ Action = $Action.id; 'Authentication context' = $(if ($context) { $contextName[$context] } else { 'None' }); Policies = $Policies; Asks = $Asks; Result = $Result }
        }
        $locationRows = @($locations | ForEach-Object { Get-ActionRow $_ 'Not judged' '' '' })

        if ($unprotected.Count -gt 0) {
            $rows = @($deciding | ForEach-Object { Get-ActionRow $_ $(if ($_ -in $unprotected) { 'Failed' } else { 'Not judged' }) '' '' }) + $locationRows
            $first = if (@($unprotected | Where-Object { $_.id -in $contextIds }).Count -gt 0) { ' Whoever can change the context of a protected action can take the protection away first.' } else { '' }
            return Complete-CAInvTest -Passed $false -Summary "$($unprotected.Count) of $(Format-CAInvCount $deciding.Count 'Conditional Access management action') $(if ($unprotected.Count -eq 1) { 'has' } else { 'have' }) no authentication context, so changes to Conditional Access need no extra verification.$first$locationText" -Table $rows -Expected $expected -Evidence $deciding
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
        $rows = [System.Collections.Generic.List[object]]::new()
        $counted = [System.Collections.Generic.List[object]]::new()
        foreach ($context in @($deciding | ForEach-Object { [string]$_.authenticationContextId } | Sort-Object -Unique)) {
            $label = $contextName[$context]
            $here = @($deciding | Where-Object { [string]$_.authenticationContextId -eq $context })
            $found = Get-CAInvContextPolicy -Context $context -Policies $policies -Strength $strength
            $policyText = @($found.Enabled | ForEach-Object { [string]$_.displayName }) -join ', '
            $asksText = @($found.Enabled | ForEach-Object { "$($_.displayName): $(Get-CAInvPolicyRequiresText -Policy $_)" }) -join '; '
            $usable = @($found.Proven) + @($found.Judge) + @($found.Unread)
            foreach ($policy in $usable) { if ($policy -notin $counted) { $counted.Add($policy) } }
            $result = @{}
            if ($found.Enabled.Count -eq 0) {
                $inactive = @($found.Inactive | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; "'$($row.Policy)' is $($row.State.ToLowerInvariant())" }) -join ', '
                $failed.Add("No enabled policy uses authentication context $label$(if ($inactive) { ": $inactive" }).")
                $result = @{ policy = 'Failed'; context = 'Failed' }
            }
            elseif ($usable.Count -eq 0) {
                $asks = @($found.Enabled | ForEach-Object {
                        $narrowing = if ($_ -in $found.Narrowed) { " (narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $_ | ForEach-Object Label) -join ', '))" } else { '' }
                        "'$($_.displayName)' asks $(Get-CAInvPolicyRequiresText -Policy $_)$narrowing"
                    }) -join '; '
                $failed.Add("No enabled policy for authentication context $label asks for extra verification at every sign-in: $asks.")
                $result = @{ policy = 'Failed'; context = 'Failed' }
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
                        if (-not $holders.ContainsKey($group)) { $holders[$group] = Get-CAInvProtectedActionHolder -Group $group -Catalog $catalog }
                        $people = $holders[$group]
                        $named = Get-CAInvPolicyRole -Policies @($usable + @($found.Narrowed))
                        $measured = Get-CAInvContextCoverage -Policy $found -Holders $people -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread
                    }
                    catch {
                        if (-not (Test-CAInvReadError $_)) { throw }
                        $skipped.Add("Coverage for authentication context $label could not be measured: $($_.Exception.Message)")
                        $result[$group] = 'Not measured'
                        continue
                    }
                    $what = if ($group -eq 'context') { 'change the authentication context of a protected action' } else { 'change Conditional Access policies' }
                    $unread = @(@($people.Unread) + @($catalog.Unlisted) | Where-Object { $_ } | Sort-Object -Unique)
                    if ($unread.Count -gt 0) { $skipped.Add("It could not be read who holds, or what is in, these roles: $($unread -join ', ').") }
                    $result[$group] = switch ($measured.Verdict) {
                        'Failed' { $failed.Add("Not everyone who can $what has to meet a policy for authentication context $label that asks for extra verification. $($measured.Coverage.Summary)"); 'Failed' }
                        'Skipped' {
                            if ($found.Unread.Count -gt 0 -and $strength.Error) { $skipped.Add("The authentication strengths could not be read ($($strength.Error)), so it is not known whether the custom strength for authentication context $label is passwordless or phishing-resistant.") }
                            else { $skipped.Add("Coverage for authentication context $label could not be fully measured. $($measured.Coverage.Summary)") }
                            'Not measured'
                        }
                        'Investigate' { $judge.Add("For authentication context $label, some people who can $what are only covered by a device requirement or block whose device filter a person must judge: $(@($found.Judge | ForEach-Object { "'$($_.displayName)'" }) -join ', ')."); 'Investigate' }
                        default { $(if ($unread.Count -gt 0) { 'Not measured' } else { 'Passed' }) }
                    }
                    if ($measured.Verdict -ne 'Passed') {
                        foreach ($item in @($measured.Coverage.Rows)) {
                            $gapRows.Add([pscustomobject]@{ Action = ''; 'Authentication context' = $label; Policies = ''; Asks = ''; Result = $item.Result; User = $item.User; Roles = [string](Get-CAInvProperty -InputObject $item -Path 'Roles' -Default ''); Why = $item.Why })
                        }
                    }
                }
            }
            foreach ($action in $here) {
                $group = if ($action.id -in $contextIds) { 'context' } else { 'policy' }
                $rows.Add((Get-ActionRow $action $result[$group] $policyText $asksText))
            }
        }
        $table = @($rows) + $locationRows
        if ($gapRows.Count -gt 0) {
            $table = @($table | Select-Object *, User, Roles, Why) + @($gapRows)
        }
        if ($failed.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "Changes to Conditional Access do not need extra verification for everyone who can make them. $(@($failed | Select-Object -Unique) -join ' ')$(if ($skipped.Count -gt 0) { " Not everything could be checked: $(@($skipped | Select-Object -Unique) -join ' ')" })$locationText" -Table $table -MaxRows 60 -Expected $expected -AffectedObjects $counted.ToArray() -AffectedObjectType ConditionalAccess -Evidence $deciding
        }
        if ($skipped.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Protected actions could not be fully checked. $(@($skipped | Select-Object -Unique) -join ' ')$locationText" -Table $table -MaxRows 60 -Evidence $deciding
        }
        if ($judge.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(@($judge | Select-Object -Unique) -join ' ')$locationText" -Table $table -MaxRows 60 -Expected $expected -AffectedObjects $counted.ToArray() -AffectedObjectType ConditionalAccess -Evidence $deciding
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $deciding.Count 'Conditional Access management action') $(if ($deciding.Count -eq 1) { 'is' } else { 'are' }) protected with an authentication context. Everyone who can perform them has to meet a policy that asks for extra verification.$locationText" -Table $table -MaxRows 60 -AffectedObjects $counted.ToArray() -AffectedObjectType ConditionalAccess -Evidence $deciding
    }
    catch { Complete-CAInvTest -Investigate -Summary "Protected-action data unavailable: $($_.Exception.Message)" }
}
