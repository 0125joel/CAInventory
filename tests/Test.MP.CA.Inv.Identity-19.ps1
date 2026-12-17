function Test-MpCAInvIdentity19 {
    [MaesterTest(Id='MP.CA.Inv.Identity-19',Title='Day-to-day admins with a permanent Global Admin role',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole)
        $ga = @($roles | Where-Object {
            $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator'
        })
        if (@($ga | Where-Object { -not $_.principalType }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary 'Some Global Administrator assignments have no principal type, so the list of administrators is incomplete.'
        }
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        if ($permanent.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No user has a permanent Global Administrator assignment.'
        }
        $emergency = @(Read-CAInvEmergencyAccount)
        if ($emergency.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No emergency accounts are confirmed, so day-to-day administrators cannot be told apart from them. Set CAInventory.EmergencyAccountUpn or CAInventory.EmergencyAccountId.'
        }
        $ids = @($emergency | ForEach-Object { $_.id })
        $daily = @($permanent | Where-Object { $_.principalId -notin $ids })
        $rows = @($daily | Sort-Object principalName | ForEach-Object { [pscustomobject]@{ Administrator = $(if ($_.principalName) { $_.principalName } else { $_.principalId }); Assignment = 'Permanent' } })
        $affected = @($daily | ForEach-Object { [pscustomobject]@{ id = $_.principalId; displayName = $(if ($_.principalName) { $_.principalName } else { $_.principalId }) } })
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $daily.Count 'day-to-day administrator') $(if ($daily.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment, not counting your emergency accounts." -Table $rows -AffectedObjects $affected -AffectedObjectType Users -Evidence $daily
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent administrator inventory could not be completed: $($_.Exception.Message)" }
}
