function Test-MpCAInvIdentity05 {
    [MaesterTest(Id='MP.CA.Inv.Identity-05',Title='Sync account excluded from CA',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncTemplate = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
        $holders = @($roles | Where-Object { $_.roleTemplate -eq $syncTemplate -or $_.roleName -eq 'Directory Synchronization Accounts' })
        if ($holders.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'The successfully read active/eligible role inventory has no Directory Synchronization Accounts role holders; normal for cloud-only tenants.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $evidence = @(foreach ($holder in $holders) {
            foreach ($policy in $policies) {
                if ($policy.state -ne 'enabled') { continue }
                $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
                $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                    @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
                if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
                if ($syncTemplate -in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())) { continue }
                if ($holder.principalId -in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())) { continue }
                [pscustomobject]@{
                    Principal=$holder.principalId; Name=$holder.principalName; Policy=$policy.displayName
                    GroupExclusionUncertain=(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()).Count -gt 0)
                }
            }
        })
        if (@($evidence | Where-Object { -not $_.GroupExclusionUncertain }).Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary 'Sync-role holders lack direct user or Directory Synchronization Accounts role exclusion from sign-in-restricting policies. Prefer excluding the role, not the replaceable account.' -Evidence $evidence
        }
        if ($evidence.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary 'Sync-role exclusions are not direct; group-based exclusions require confirmation. Prefer excluding the Directory Synchronization Accounts role.' -Evidence $evidence }
        Complete-CAInvTest -Passed $true -Summary 'Every sync-role holder has a direct user or sync-role exclusion from every enabled sign-in-restricting policy.' -Evidence $holders
    }
    catch { Complete-CAInvTest -Investigate -Summary "Sync-account exclusion data unavailable: $($_.Exception.Message)" }
}
