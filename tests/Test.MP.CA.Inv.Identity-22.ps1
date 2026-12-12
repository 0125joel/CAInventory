function Test-MpCAInvIdentity22 {
    [MaesterTest(Id='MP.CA.Inv.Identity-22',Title='Security info registration protected',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1098.005',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $registration = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains 'urn:user:registersecurityinfo'
        })
        $qualifying = [System.Collections.Generic.List[object]]::new()
        $protecting = [System.Collections.Generic.List[object]]::new()
        $partial = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $registration) {
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $operator = Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            # A device control counts only when no non-device control is an alternative to it.
            $device = ($controls -contains 'compliantDevice' -or $controls -contains 'domainJoinedDevice') -and
                -not ($operator -eq 'OR' -and @($controls | Where-Object { $_ -notin @('compliantDevice', 'domainJoinedDevice') }).Count -gt 0)
            if (-not ((Test-CAInvPolicyRequiresMfa -Policy $policy) -or (Test-CAInvPolicyBlocks -Policy $policy) -or $device)) { continue }
            # Microsoft's template excludes all trusted locations, so locations do not narrow here; any other
            # condition limits the policy to part of the sign-ins, and such a policy neither covers nor compensates.
            $allUsers = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
            $narrowed = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow Locations).Count -gt 0
            if (-not $narrowed) { $qualifying.Add($policy) }
            if ($allUsers -and -not $narrowed) { $protecting.Add($policy) } else { $partial.Add($policy) }
        }
        $expected = 'An enabled policy targets the register security information user action for all users, sets no condition other than locations, and requires MFA, a compliant device or a block, so nobody can add a sign-in method without proving who they are.'
        if ($protecting.Count -gt 0) {
            $exclusions = Get-CAInvExclusionCoverage -Policies $qualifying
            if ($exclusions.Verdict -ne 'Passed') {
                return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Registering security information is not protected for every user.' -AffectedObjects $protecting
            }
            $rows = if ($exclusions.Rows.Count -gt 0) { $exclusions.Rows } else { @($protecting | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
            # Microsoft's template uses MFA or a trusted location; say so when the protection rests on the device alone.
            $mfaOrBlock = @($protecting | Where-Object { (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_) })
            $deviceNote = if ($mfaOrBlock.Count -eq 0) { ' The protection rests on a compliant or hybrid joined device, not on MFA: users without a managed device, for example during onboarding, need another way in, such as a Temporary Access Pass.' } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $protecting.Count 'enabled policy' 'enabled policies') protect$(if ($protecting.Count -eq 1) { 's' }) registering security information for all users.$deviceNote$($exclusions.Note)" -Table $rows -AffectedObjects $protecting -AffectedObjectType ConditionalAccess -Evidence $protecting
        }
        if ($partial.Count -gt 0) {
            $narrowedAll = @($partial | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' })
            if ($narrowedAll.Count -eq $partial.Count) {
                $finding = Get-CAInvNarrowedFinding -Policies $narrowedAll -Allow Locations -Singular 'protects registering security information for all users' -Plural 'protect registering security information for all users'
                return Complete-CAInvTest -Passed $false -Summary "No policy protects registering security information for all users at every sign-in, so someone with a stolen password can add their own sign-in method. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowedAll -AffectedObjectType ConditionalAccess -Evidence $narrowedAll
            }
            $rows = @($partial | ForEach-Object {
                    $row = Get-CAInvPolicyRow -Policy $_
                    $conditions = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow Locations | ForEach-Object Label)
                    $missing = @($(if (@(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -notcontains 'All') { 'Only some users' }), $(if ($conditions.Count) { "Narrowed by $($conditions -join ', ')" }) | Where-Object { $_ }) -join '; '
                    [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'What is missing' = $missing }
                })
            return Complete-CAInvTest -Passed $false -Summary "No policy protects registering security information for all users, so someone with a stolen password can add their own sign-in method. $(Format-CAInvCount $partial.Count 'enabled policy' 'enabled policies') cover$(if ($partial.Count -eq 1) { 's' }) only some users or only part of the sign-ins." -Table $rows -Expected $expected -AffectedObjects $partial -AffectedObjectType ConditionalAccess -Evidence $partial
        }
        if ($registration.Count -gt 0) {
            $rows = @($registration | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'What is missing' = 'Requires no MFA, compliant device or block' } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $registration.Count 'enabled policy' 'enabled policies') target$(if ($registration.Count -eq 1) { 's' }) registering security information, but none requires MFA, a compliant device or a block." -Table $rows -Expected $expected -AffectedObjects $registration -AffectedObjectType ConditionalAccess -Evidence $registration
        }
        # Name policies that target the action but are not on, as the other checks do.
        $notOn = @($policies | Where-Object { -not (Test-CAInvPolicyEnabled -Policy $_) -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains 'urn:user:registersecurityinfo' })
        if ($notOn.Count -gt 0) {
            $rows = @($notOn | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            return Complete-CAInvTest -Passed $false -Summary "No policy that is on protects registering security information, so someone with a stolen password can add their own sign-in method. $(Format-CAInvCount $notOn.Count 'policy' 'policies') $(if ($notOn.Count -eq 1) { 'targets' } else { 'target' }) it but $(if ($notOn.Count -eq 1) { 'is' } else { 'are' }) in report-only or off." -Table $rows -Expected $expected -AffectedObjects $notOn -AffectedObjectType ConditionalAccess -Evidence $notOn
        }
        Complete-CAInvTest -Passed $false -Summary "Among your $(Format-CAInvCount $policies.Count 'policy' 'policies'), none protects registering security information, so someone with a stolen password can add their own sign-in method." -Expected $expected -Evidence $registration
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security info registration protection could not be assessed: $($_.Exception.Message)" }
}
