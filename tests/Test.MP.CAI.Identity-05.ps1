function Test-MpCaiIdentity05 {
    [MaesterTest(Id='MP.CAI.Identity-05',Title='Sync account excluded from CA',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CaiIdentityRole -IncludeEligible)
        $syncTemplate = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
        $holders = @($roles | Where-Object { $_.roleTemplate -eq $syncTemplate -or $_.roleName -eq 'Directory Synchronization Accounts' })
        if ($holders.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'The successfully read active/eligible role inventory has no Directory Synchronization Accounts role holders; normal for cloud-only tenants.' }
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $evidence = @(foreach ($holder in $holders) {
            foreach ($policy in $policies) {
                if ($policy.state -ne 'enabled') { continue }
                $apps = @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
                $stepUps = @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                    @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
                if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
                if ($syncTemplate -in @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())) { continue }
                if ($holder.principalId -in @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())) { continue }
                [pscustomobject]@{
                    Principal=$holder.principalId; Name=$holder.principalName; Policy=$policy.displayName
                    GroupExclusionUncertain=(@(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()).Count -gt 0)
                }
            }
        })
        if (@($evidence | Where-Object { -not $_.GroupExclusionUncertain }).Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary 'Sync-role holders lack direct user or Directory Synchronization Accounts role exclusion from sign-in-restricting policies. Prefer excluding the role, not the replaceable account.' -Evidence $evidence
        }
        if ($evidence.Count -gt 0) { return Complete-CaiTest -Investigate -Summary 'Sync-role exclusions are not direct; group-based exclusions require confirmation. Prefer excluding the Directory Synchronization Accounts role.' -Evidence $evidence }
        Complete-CaiTest -Passed $true -Summary 'Every sync-role holder has a direct user or sync-role exclusion from every enabled sign-in-restricting policy.' -Evidence $holders
    }
    catch { Complete-CaiTest -Investigate -Summary "Sync-account exclusion data unavailable: $($_.Exception.Message)" }
}
