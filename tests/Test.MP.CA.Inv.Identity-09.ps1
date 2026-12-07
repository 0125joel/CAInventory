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
        $summary = "$(Format-CAInvCount $permanent.Count 'user') $(if ($permanent.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment. Microsoft recommends fewer than five."
        $rows = @($ga | Sort-Object @{ Expression = { -not ($_.assignmentType -eq 'Assigned' -and [string]::IsNullOrEmpty([string]$_.endDateTime)) } }, principalName | ForEach-Object {
            [pscustomobject]@{
                User       = $(if ($_.principalName) { $_.principalName } else { $_.principalId })
                Assignment = $(if ($_.assignmentType -eq 'Assigned' -and [string]::IsNullOrEmpty([string]$_.endDateTime)) { 'Permanent' } elseif ($_.assignmentType -eq 'Assigned') { 'Active until a set date' } else { [string]$_.assignmentType })
            }
        })
        $affected = @($permanent | ForEach-Object { [pscustomobject]@{ id = $_.principalId; displayName = $(if ($_.principalName) { $_.principalName } else { $_.principalId }) } })
        if ($permanent.Count -eq 0 -or $permanent.Count -ge 5) { return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'One to four users have a permanent Global Administrator assignment. Make the others eligible through PIM.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga
    }
    catch { Complete-CAInvTest -Investigate -Summary "Active/eligible role inventory unavailable: $($_.Exception.Message)" }
}
