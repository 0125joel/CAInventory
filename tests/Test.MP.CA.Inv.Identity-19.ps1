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
            return Complete-CAInvTest -Investigate -Summary 'Some Global Administrator assignments have no principal type; the inventory is incomplete.'
        }
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        if ($permanent.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No permanent Global Administrator user assignments were found; emergency-access readiness is assessed separately.'
        }
        $emergency = @(Read-CAInvEmergencyAccount)
        if ($emergency.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No emergency accounts were confirmed, so permanent day-to-day administrators cannot be counted.'
        }
        $ids = @($emergency | ForEach-Object { $_.id })
        $daily = @($permanent | Where-Object { $_.principalId -notin $ids })
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($daily.Count) day-to-day administrators with permanent Global Administrator assignments; no numeric threshold is applied." -Evidence $daily
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent administrator inventory could not be completed: $($_.Exception.Message)" }
}
