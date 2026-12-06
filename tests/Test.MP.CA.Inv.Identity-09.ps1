function Test-MpCAInvIdentity09 {
    [MaesterTest(Id='MP.CA.Inv.Identity-09',Title='Number of permanent Global Admins',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $ga = @($roles | Where-Object {
            ($_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator') -and
            $_.principalType -eq '#microsoft.graph.user'
        })
        $permanent = @($ga | Where-Object { $_.assignmentType -eq 'Assigned' -and [string]::IsNullOrEmpty([string]$_.endDateTime) })
        $summary = "$($permanent.Count) permanent Global Administrator user assignments. Permanent means Assigned with no endDateTime; Activated and Eligible assignments do not count. Recommended range is one through four."
        if ($permanent.Count -eq 0 -or $permanent.Count -ge 5) { return Complete-CAInvTest -Investigate -Summary $summary -Evidence $ga }
        Complete-CAInvTest -Passed $true -Summary $summary -Evidence $ga
    }
    catch { Complete-CAInvTest -Investigate -Summary "Active/eligible role inventory unavailable: $($_.Exception.Message)" }
}
