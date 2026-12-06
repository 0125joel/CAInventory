function Test-MpCaiDevice11 {
    [MaesterTest(Id='MP.CAI.Device-11',Title='App protection policy coverage across the CA target audience',Severity='High',Service='Graph',Product='entra',LongRunning=$true,Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) { return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $relevant = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $policies) {
            $state = [string](Get-CaiProperty $policy 'state' '')
            if ($state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) {
                throw "Conditional Access policy '$($policy.displayName)' has unknown state '$state'."
            }
            if ($state -eq 'disabled') { continue }
            $controls = @(Get-CaiProperty $policy 'grantControls.builtInControls' @())
            if ('compliantApplication' -notin $controls) { continue }
            $operator = [string](Get-CaiProperty $policy 'grantControls.operator' '')
            if ($operator -notin @('AND', 'OR')) { throw 'A policy requiring app protection has an unknown grant operator.' }
            $strength = [bool](Get-CaiProperty $policy 'grantControls.authenticationStrength.id' '')
            $count = $controls.Count + [int]$strength
            if ($operator -eq 'OR' -and $count -gt 1) {
                $alternatives = @($controls | Where-Object { $_ -ne 'compliantApplication' })
                $migration = -not $strength -and $alternatives.Count -gt 0 -and
                    @($alternatives | Where-Object { $_ -ne 'approvedApplication' }).Count -eq 0
                if (-not $migration) { continue }
                $mode = 'migration'
            }
            else { $mode = 'enforced' }
            if (-not (Get-CaiProperty $policy 'conditions.users')) {
                throw "Relevant policy '$($policy.displayName)' has no user conditions."
            }
            $relevant.Add([pscustomobject]@{ Policy=$policy; Mode=$mode })
        }
        if ($relevant.Count -eq 0) {
            return Complete-CaiTest -Passed $true -Summary "No non-disabled Conditional Access policy requires app protection as a mandatory grant. Report-only policy state is included as a dependency inventory."
        }

        $tenantUsers = @(Read-CaiGraph 'users?$select=id,userPrincipalName,userType,assignedLicenses')
        if ($tenantUsers.Count -eq 0) { throw 'The tenant user population could not be established.' }
        $ios = @(Get-CaiAppProtectionTargets -CollectionUri 'deviceAppManagement/iosManagedAppProtections')
        $android = @(Get-CaiAppProtectionTargets -CollectionUri 'deviceAppManagement/androidManagedAppProtections')
        $byPlatform = @{ iOS=$ios; Android=$android }
        $findings = [System.Collections.Generic.List[object]]::new()
        $uncertain = [System.Collections.Generic.List[string]]::new()
        $checked = [System.Collections.Generic.List[string]]::new()
        $notes = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $relevant) {
            $policy = $item.Policy
            $platforms = @(Get-CaiCaMobilePlatforms -Policy $policy)
            if ($platforms.Count -eq 0) {
                $uncertain.Add("$($policy.displayName): no iOS or Android platform is in scope; this check does not assess Windows app protection.")
                continue
            }
            foreach ($platform in $platforms) {
                $protection = @($byPlatform[$platform])
                $label = "$($policy.displayName) ($platform)"
                if ($protection.Count -eq 0) {
                    if ($item.Mode -eq 'migration') { $uncertain.Add("$label has no assigned app protection policy while approvedApplication remains an alternative.") }
                    else { $findings.Add([pscustomobject]@{ Policy=$label; UncoveredUsers='No assigned app protection policy'; Mode=$item.Mode }) }
                    continue
                }
                $coverage = Test-CaiAppProtectionAudience -Policy $policy -Protections $protection -TenantUsers $tenantUsers
                if ($coverage.MissingGroups.Count -gt 0) {
                    $notes.Add("$label references group(s) that no longer exist and contribute no members: $($coverage.MissingGroups -join ', ').")
                }
                if ($coverage.Uncovered.Count -gt 0) {
                    if ($coverage.HasRoleTarget) {
                        $uncertain.Add("$label has uncovered measured users and an unexpanded role target.")
                    }
                    elseif ($item.Mode -eq 'migration') {
                        $uncertain.Add("$label has uncovered users; approvedApplication is an alternative, so this is a migration review, not a current blocking verdict.")
                    }
                    else {
                        $findings.Add([pscustomobject]@{
                            Policy=$label; TargetUserCount=$coverage.TargetCount
                            UncoveredUserCount=$coverage.Uncovered.Count
                            SampleUncoveredUserIds=@($coverage.Uncovered | Select-Object -First 10)
                        })
                    }
                }
                elseif ($coverage.GuestAmbiguousCount -gt 0) {
                    $uncertain.Add("$label has $($coverage.GuestAmbiguousCount) uncovered user(s) that the guest/external-user exclusion may remove; userType alone cannot decide that.")
                }
                elseif ($coverage.HasRoleTarget) {
                    $uncertain.Add("$label appeared covered for resolved users, but a role target was not expanded.")
                }
                else { $checked.Add($label) }
            }
        }
        if ($findings.Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary "$($findings.Count) mandatory app-protection policy/platform combinations have an uncovered target audience. $($uncertain.Count) other combination(s) remain unresolved." -Evidence @($findings.ToArray() + $uncertain.ToArray() + $notes.ToArray())
        }
        if ($uncertain.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($uncertain.Count) relevant policy/platform combinations need review; role expansion and Windows coverage are not inferred." -Evidence @($uncertain.ToArray() + $notes.ToArray())
        }
        Complete-CaiTest -Passed $true -Summary "Measured audience containment for $($checked.Count) mandatory app-protection policy/platform combinations. Nested group interpretation and collection completeness remain limitations." -Evidence @($checked.ToArray() + $notes.ToArray())
    }
    catch { Complete-CaiTest -Investigate -Summary "App protection audience coverage could not be completely assessed: $($_.Exception.Message)" }
}
