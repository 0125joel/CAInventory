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
        $narrowed = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $registration) {
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $operator = Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            # A device control counts only when no non-device control is an alternative to it.
            $device = ($controls -contains 'compliantDevice' -or $controls -contains 'domainJoinedDevice') -and
                -not ($operator -eq 'OR' -and @($controls | Where-Object { $_ -notin @('compliantDevice', 'domainJoinedDevice') }).Count -gt 0)
            if (-not ((Test-CAInvPolicyRequiresMfa -Policy $policy) -or (Test-CAInvPolicyBlocks -Policy $policy) -or $device)) { continue }
            # Microsoft's template excludes all trusted locations, so locations do not narrow here; any other
            # condition limits the policy to part of the sign-ins, and such a policy does not count.
            if (@(Get-CAInvPolicyNarrowing -Policy $policy -Allow Locations).Count -gt 0) { $narrowed.Add($policy) } else { $qualifying.Add($policy) }
        }
        $expected = 'Every enabled user is included, and not excluded, by an enabled policy that targets the register security information user action, sets no condition other than locations, and requires MFA, a compliant device or a block, so nobody can add a sign-in method without proving who they are. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -gt 0) {
            $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow Locations
            if ($coverage.Verdict -ne 'Passed') {
                return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Registering security information is not protected for every user.' -Expected $expected -AffectedObjects $qualifying
            }
            $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
            # Microsoft's template uses MFA or a trusted location; say so when the protection rests on the device alone.
            $mfaOrBlock = @($qualifying | Where-Object { (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_) })
            $deviceNote = if ($mfaOrBlock.Count -eq 0) { ' The protection rests on a compliant or hybrid joined device, not on MFA: users without a managed device, for example during onboarding, need another way in, such as a Temporary Access Pass.' } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "Registering security information is protected for every user, through $(Format-CAInvCount $qualifying.Count 'enabled policy' 'enabled policies').$deviceNote$($coverage.Note)" -Table $rows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
        }
        if ($narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow Locations -Singular 'protects registering security information' -Plural 'protect registering security information'
            return Complete-CAInvTest -Passed $false -Summary "No policy protects registering security information at every sign-in, so someone with a stolen password can add their own sign-in method. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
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
