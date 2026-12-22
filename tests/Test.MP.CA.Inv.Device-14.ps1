function Test-MpCAInvDevice14 {
    [MaesterTest(Id='MP.CA.Inv.Device-14',Title='Managed device required for all users',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='High',Mitre='T1078.004',Control='cis-m365:5.2.2.9',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-compliance',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $openSlices = @()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $expected = 'Every enabled internal user can only get in from a compliant or hybrid joined device, or not at all, through enabled policies for all resources. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Device-14'
        $sorted = Get-CAInvManagedDevicePolicy -Policies $policies
        $none = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted
        $openSlices = @($none.OpenSlices)
        if (@($sorted.Candidates | Where-Object { -not $_.Reason -and $_.AllResources }).Count -eq 0) {
            $affected = @($none.NotCounted | ForEach-Object Policy)
            $lead = if ($none.HasCounted) { "Not every internal user needs a managed device. No counted policy covers: $($none.MissingSlices -join '; ')." }
                else { 'No enabled policy requires a managed device for all resources, so company data can be reached from any device.' }
            return Complete-CAInvTest -Passed $false -Summary "$lead$(Get-CAInvManagedDeviceText -Result $none)" -Table @(Get-CAInvManagedDeviceRow -Result $none) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess
        }

        $users = @(Get-CAInvCoverageUser | Where-Object { (Get-CAInvUserGuestType -User $_) -notin 'b2bCollaborationGuest', 'b2bCollaborationMember' })
        $named = Get-CAInvPolicyRole -Policies @($sorted.Candidates | Where-Object { -not $_.Reason } | ForEach-Object Policy)
        $result = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -Users $users -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread
        $coverage = $result.Coverage

        # Extra fact, after the verdict is known; it never changes it.
        $factText = ''
        $fact = Get-CAInvSignInFact -Query 'SigninLogs | where TimeGenerated > ago({days}d) and ResultType == "0" | where UserType == "Member" | summarize Total = count(), SignIns = countif(tostring(DeviceDetail.isManaged) != "true"), Users = dcountif(UserId, tostring(DeviceDetail.isManaged) != "true")'
        # Without any successful sign-in in scope the log says nothing.
        if ($fact.Read -and $fact.Rows.Count -gt 0 -and [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -gt 0) {
            $signIns = [long]$fact.Rows[0].SignIns
            $factText = if ($signIns -gt 0) { " In the last $($fact.Days) days there were $signIns successful interactive sign-ins by $([long]$fact.Rows[0].Users) members from a device that is not managed." }
            else { " The logs of the last $($fact.Days) days show no successful interactive sign-in of a member from a device that is not managed." }
        }

        $tail = "$(Get-CAInvManagedDeviceText -Result $result)$factText"
        $affected = @($result.Counted) + @($result.Judge)
        if ($affected.Count -eq 0) { $affected = @($result.NotCounted | ForEach-Object Policy) }

        if ($result.Verdict -in 'Failed', 'Skipped') {
            $missingText = if ($result.Verdict -eq 'Failed' -and $result.MissingSlices.Count -gt 0) { " No counted policy covers: $($result.MissingSlices -join '; ')." } else { '' }
            $coverage.Summary = "$($coverage.Summary)$tail"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead "Not every internal user needs a managed device.$missingText" -Expected $expected -AffectedObjects $affected
        }
        if ($result.Verdict -eq 'Investigate') {
            $names = @($result.Judge | ForEach-Object { "'$($_.displayName)'" }) -join ', '
            return Complete-CAInvTest -Investigate -Summary "Managed devices for all users need a judgement: $($result.ProvenCovered) users are proven covered, the others depend on the device filter of $names.$tail" -Table @(Get-CAInvManagedDeviceJudgeRow -Result $result) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $coverage.Evidence
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @(Get-CAInvManagedDeviceRow -Result $result) }
        Complete-CAInvTest -Passed $true -Summary "Every enabled internal user can only get in from a compliant or hybrid joined device, or not at all.$($coverage.Note)$tail" -Table $rows -MaxRows 60 -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence @($affected | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })
    }
    catch {
        # What no policy covers is open for everyone, whoever the users are.
        if ($openSlices.Count -gt 0 -and (Test-CAInvReadError $_)) {
            return Complete-CAInvTest -Passed $false -Summary "Not every internal user needs a managed device. No counted policy covers: $($openSlices -join '; '). The users could not be read: $($_.Exception.Message)" -Table @(Get-CAInvManagedDeviceRow -Result $none) -Expected $expected -AffectedObjects @(@($none.Counted) + @($none.Judge)) -AffectedObjectType ConditionalAccess
        }
        Complete-CAInvTest -Investigate -Summary "Managed devices for all users could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies and users can be read.'
    }
}
