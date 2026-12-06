function Test-MpCAInvEmergency08 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-08',Title='Emergency access without dependency on PIM',Product='entra',Feature='privileged-identity-management',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag='Emergency',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole)
        $ga = @($roles | Where-Object {
            $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator'
        })
        if (@($ga | Where-Object { -not $_.principalType }).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Some Global Administrator assignments have no principal type; permanent user assignments cannot be determined.'
        }
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        if ($permanent.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No user has a permanent active Global Administrator assignment.'
        }
        $emergency = @(Read-CAInvEmergencyAccount)
        if ($emergency.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$($permanent.Count) permanent Global Administrator assignments exist, but no emergency accounts were configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess whether they include emergency access."
        }
        $ids = @($emergency | ForEach-Object { $_.id })
        $matched = @($permanent | Where-Object { $_.principalId -in $ids })
        Complete-CAInvTest -Passed ($matched.Count -gt 0) -Summary "$($matched.Count) confirmed emergency accounts have a permanent Global Administrator assignment; the source criterion requires at least one." -Evidence $matched
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent emergency access could not be assessed: $($_.Exception.Message)" }
}
