function Test-MpCAInvDevice14 {
    [MaesterTest(Id='MP.CA.Inv.Device-14',Title='Managed device required for all users',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='High',Mitre='T1078.004',Control='cis-m365:5.2.2.9',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-compliance',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $openSlices = @()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $expected = 'Every internal user is covered by policies that are on and require a compliant or hybrid joined device, or block, for all resources. Only emergency accounts and Directory Synchronization Accounts may be left out.'
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Device-14'
        $sorted = Get-CAInvManagedDevicePolicy -Policies $policies -ClientApp
        $none = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -ClientApp
        $openSlices = @($none.OpenSlices)
        if (@($sorted.Candidates | Where-Object { -not $_.Reason -and $_.AllResources }).Count -eq 0) {
            $affected = @($none.NotCounted | ForEach-Object Policy)
            $summary = if ($none.HasCounted) { "Managed devices are required for only part of the resources. Open to any device: $($none.MissingSlices -join '; ')." }
                elseif (@($none.NotCounted | Where-Object { Test-CAInvPolicyEnabled $_.Policy }).Count -gt 0) { 'No single policy that is on requires a managed device for all resources and every sign-in.' }
                else { 'No policy that is on requires a managed device for all resources. Every user can sign in from any device.' }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table @(Get-CAInvManagedDeviceRow -Result $none) -Fact (Get-CAInvManagedDeviceFact -Result $none) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence (@($affected) + @($none.Counted) + @($none.Alternative))) -Fix (Get-CAInvManagedDeviceFix -Result $none)
        }

        $users = @(Get-CAInvCoverageUser | Where-Object { (Get-CAInvUserGuestType -User $_) -notin 'b2bCollaborationGuest', 'b2bCollaborationMember' })
        $result = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -Users $users -ClientApp
        $coverage = $result.Coverage
        Set-CAInvManagedDeviceReason -Result $result
        $facts = Get-CAInvManagedDeviceFact -Result $result

        # Extra fact, after the verdict is known; it never changes it.
        $impact = ''
        $fact = Get-CAInvSignInFact -Query "SigninLogs | where TimeGenerated > ago({days}d) and ResultType == `"0`" | where UserType == `"Member`" | $(Get-CAInvUnmanagedSignInKql)"
        # Without any successful sign-in in scope the log says nothing.
        if ($fact.Read -and $fact.Rows.Count -gt 0 -and [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -gt 0) {
            $signIns = [long]$fact.Rows[0].SignIns
            $facts['Sign-ins from unmanaged devices'] = "$signIns by $(Format-CAInvCount ([long]$fact.Rows[0].Users) 'member') in the last $($fact.Days) days."
            if ($signIns -gt 0) { $impact = "In the last $($fact.Days) days $(Format-CAInvCount ([long]$fact.Rows[0].Users) 'member') signed in from an unmanaged device. They lose access until they have a managed one." }
        }

        $affected = @($result.Counted) + @($result.Judge)
        if ($affected.Count -eq 0) { $affected = @($result.NotCounted | ForEach-Object Policy) }
        $policyRows = @(Get-CAInvManagedDeviceRow -Result $result)
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence (@($result.Counted) + @($result.Judge) + @($result.NotCounted | ForEach-Object Policy) + @($result.Alternative))); users = @($coverage.Evidence) })
        $common = @{ Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($coverage.Total -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'There is no enabled internal user to judge.' -PolicyTable $policyRows -Fix 'Nothing to fix: there is no user to judge.' @common
        }
        if ($result.Verdict -eq 'Failed') {
            $openText = if ($result.MissingSlices.Count -gt 0) { " Open to any device: $($result.MissingSlices -join '; ')." } else { '' }
            return Complete-CAInvTest -Passed $false -Summary "$($coverage.Covered) of $(Format-CAInvCount $coverage.Total 'internal user') $(if ($coverage.Covered -eq 1) { 'needs' } else { 'need' }) a managed device.$openText" -PolicyTable $policyRows -Table $coverage.ShortRows -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix (Get-CAInvManagedDeviceFix -Result $result -WatchOut $impact) @common
        }
        if ($result.Verdict -eq 'Skipped') {
            return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: for $(Format-CAInvCount ($coverage.Unknown.Count + $coverage.Uncovered.Count) 'user') the table says what is missing. $($coverage.Count)" -PolicyTable $policyRows -Table $coverage.ShortRows -Fix (Get-CAInvCoverageSkipFix -Coverage $coverage -Permission $permission) @common
        }
        if ($result.Verdict -eq 'Investigate') {
            $names = @($result.Judge | ForEach-Object { [string]$_.displayName })
            $fix = Format-CAInvFix -Goal "check the device filter of $(Format-CAInvFixName $names)." -Steps @(
                'Does the rule in the table leave out a device that is not managed? Then it is a gap.'
                'Remove the filter, or set it to **Include filtered devices in policy** with rule `device.isCompliant -ne True -and device.trustType -ne "ServerAD"`.'
                'Is every device that the filter leaves out one you trust? Then there is nothing to fix.'
            ) -Link ([ordered]@{ 'Filter for devices' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-condition-filters-for-devices' })
            return Complete-CAInvTest -Investigate -Summary "$($result.ProvenCovered) users certainly need a managed device. For the others it depends on a device filter that a person must judge." -PolicyTable $policyRows -Table @(Get-CAInvManagedDeviceJudgeRow -Result $result) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary "Every internal user needs a managed device, or is blocked. $($coverage.Count)" -PolicyTable $policyRows -Table $coverage.ShortRows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
    }
    catch {
        # What no policy covers is open for everyone, whoever the users are.
        if ($openSlices.Count -gt 0 -and (Test-CAInvReadError $_)) {
            return Complete-CAInvTest -Passed $false -Summary "Not every internal user needs a managed device. Open to any device: $($openSlices -join '; ')." -Table @(Get-CAInvManagedDeviceRow -Result $none) -Fact ([ordered]@{ 'Not read' = $_.Exception.Message }) -Expected $expected -AffectedObjects @(@($none.Counted) + @($none.Judge)) -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence (@($none.Counted) + @($none.Judge) + @($none.NotCounted | ForEach-Object Policy))) -Fix (Get-CAInvManagedDeviceFix -Result $none)
        }
        Complete-CAInvTest -Investigate -Summary "Managed devices for all users could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies and users can be read.' -Fix (Get-CAInvReadFix -Permission $permission)
    }
}
