function Test-MpCAInvIdentity22 {
    [MaesterTest(Id='MP.CA.Inv.Identity-22',Title='Security info registration protected',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $registration = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains 'urn:user:registersecurityinfo'
        })
        $qualifying = [System.Collections.Generic.List[object]]::new()
        $narrowed = [System.Collections.Generic.List[object]]::new()
        # A device control counts only when no non-device control is an alternative to it.
        function Test-DeviceGrant($Policy) {
            $controls = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @())
            $operator = Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default 'AND'
            ($controls -contains 'compliantDevice' -or $controls -contains 'domainJoinedDevice') -and
                -not ($operator -eq 'OR' -and @($controls | Where-Object { $_ -notin @('compliantDevice', 'domainJoinedDevice') }).Count -gt 0)
        }
        foreach ($policy in $registration) {
            $device = Test-DeviceGrant $policy
            if (-not ((Test-CAInvPolicyRequiresMfa -Policy $policy) -or (Test-CAInvPolicyBlocks -Policy $policy) -or $device)) { continue }
            # Microsoft's template excludes all trusted locations, so locations do not narrow here; any other
            # condition limits the policy to part of the sign-ins, and such a policy does not count.
            if (@(Get-CAInvPolicyNarrowing -Policy $policy -Allow Locations).Count -gt 0) { $narrowed.Add($policy) } else { $qualifying.Add($policy) }
        }
        $expected = 'Every enabled user needs MFA, a compliant device or a block to register security information, from a policy that is on and sets no condition other than locations.'
        $action = 'urn:user:registersecurityinfo'
        $targeting = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains $action } | Sort-Object { [string]$_.displayName })
        $policyRows = @(foreach ($policy in $targeting) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $counted = if ($policy -in $qualifying) { 'Yes' }
                    elseif ($policy -in $narrowed) { "No, narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $policy -Allow Locations | ForEach-Object Label) -join ', ')" }
                    elseif (-not (Test-CAInvPolicyEnabled -Policy $policy)) { "No, $($row.State.ToLowerInvariant())" }
                    elseif (-not (Test-CAInvPolicyModernClients -Policy $policy)) { 'No, not for modern clients' }
                    else { 'No, requires no MFA, compliant device or block' }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $counted }
            })
        $link = [ordered]@{ 'Protect security info registration' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration' }
        $watch = @(
            'Give people without a method a Temporary Access Pass first (`MP.CA.Inv.Auth-03`), or they cannot register.'
            'A Temporary Access Pass does not work for guests. Microsoft has a separate policy for them that blocks registration outside trusted locations.'
        )
        $settings = [ordered]@{
            'Users, include'            = 'All users'
            'Users, exclude'            = 'Emergency accounts and the role Directory Synchronization Accounts'
            'Target resources'          = 'User actions: Register security information'
            'Conditions'                = 'None, or Locations that exclude trusted locations'
            'Grant'                     = 'Require multifactor authentication'
        }
        if ($qualifying.Count -gt 0) {
            $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow Locations
            if ($coverage.Verdict -ne 'Passed') {
                return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Registering security information is not protected for every user.' -Expected $expected -AffectedObjects $qualifying -PolicyTable $policyRows -EvidencePolicy $targeting -Goal 'bring the users in the table under a policy that already protects registration.' -WatchOut $watch[0] -Link $link -Permission $permission
            }
            # Microsoft's template uses MFA or a trusted location; say so when the protection rests on the device alone.
            $mfaOrBlock = @($qualifying | Where-Object { (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_) })
            $facts = [ordered]@{}
            $rest = $coverage.Note.Replace(" $($coverage.Count)", '').Trim()
            $facts['Counted'] = $coverage.Count
            if ($rest) { $facts['Users'] = $rest }
            if ($mfaOrBlock.Count -eq 0) { $facts['Device only'] = 'The protection rests on a compliant or hybrid joined device, not on MFA. New users without a managed device need another way in, such as a Temporary Access Pass.' }
            $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $targeting); users = @($coverage.Evidence) })
            $left = if ($coverage.Allowed.Count -gt 0) { "; $($coverage.Allowed.Count) $(if ($coverage.Allowed.Count -eq 1) { 'is' } else { 'are' }) left out as allowed" } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "Every user is protected when registering security information, through $(Format-CAInvCount $qualifying.Count 'policy' 'policies') that $(if ($qualifying.Count -eq 1) { 'is' } else { 'are' }) on$left." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact $facts -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix 'Nothing to fix.'
        }
        if ($narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow Locations -Singular 'protects registering security information' -Plural 'protect registering security information'
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary $finding.Summary -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
        }
        if ($registration.Count -gt 0) {
            $rows = @($registration | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'What is missing' = 'Requires no MFA, compliant device or block' } })
            $fix = Format-CAInvFix -Goal "make $(Format-CAInvFixName @($registration | ForEach-Object displayName)) ask for proof of identity." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                'Under **Grant**, select **Require multifactor authentication** and choose **Require all the selected controls**.'
                'Check that **Users** includes all users, and use **What If** for one of them.'
            ) -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $registration.Count 'policy' 'policies') that $(if ($registration.Count -eq 1) { 'is' } else { 'are' }) on $(if ($registration.Count -eq 1) { 'targets' } else { 'target' }) registering security information, but none requires MFA, a compliant device or a block." -Table $rows -Expected $expected -AffectedObjects $registration -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
        }
        # Name policies that target the action but are not on, as the other checks do.
        $notOn = @($targeting | Where-Object { -not (Test-CAInvPolicyEnabled -Policy $_) })
        if ($notOn.Count -gt 0) {
            $rows = @($notOn | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            # Only a policy that would count once on is offered to switch on.
            $ready = @($notOn | Where-Object {
                    ((Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_) -or (Test-DeviceGrant $_)) -and
                        (Test-CAInvPolicyModernClients -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow Locations).Count -eq 0
                })
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -Ready @($ready | ForEach-Object displayName) -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary "No policy that is on protects registering security information. $(Format-CAInvCount $notOn.Count 'policy' 'policies') $(if ($notOn.Count -eq 1) { 'targets' } else { 'target' }) it in report-only or off." -Table $rows -Expected $expected -AffectedObjects $notOn -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $notOn) -Fix $fix
        }
        $fix = Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -WatchOut $watch -Link $link
        Complete-CAInvTest -Passed $false -Summary "None of your $(Format-CAInvCount $policies.Count 'policy' 'policies') protects registering security information." -Fact ([ordered]@{ Policies = 'No policy targets the user action Register security information.' }) -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security info registration protection could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
