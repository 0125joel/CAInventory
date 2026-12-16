function Test-MpCAInvIdentity05 {
    [MaesterTest(Id='MP.CA.Inv.Identity-05',Title='Sync account excluded from CA',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncTemplate = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
        $holders = @($roles | Where-Object { $_.roleTemplate -eq $syncTemplate -or $_.roleName -eq 'Directory Synchronization Accounts' })
        if ($holders.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No account holds the Directory Synchronization Accounts role. That is normal for tenants without Entra Connect or Cloud Sync.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $includeGroupIds = @(foreach ($policy in $policies) { if ($policy.state -eq 'enabled') { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @() } })
        $members = Read-CAInvIdentityMembership -GroupIds $includeGroupIds
        $evidence = @(foreach ($holder in $holders) {
            $heldRoles = @($roles | Where-Object { $_.principalId -eq $holder.principalId } | ForEach-Object { $_.roleTemplate })
            foreach ($policy in $policies) {
                if ($policy.state -ne 'enabled') { continue }
                # A policy that does not include the account cannot block it, whatever it excludes.
                $includeUsers = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
                $included = $includeUsers -contains 'All' -or $includeUsers -contains $holder.principalId -or
                    @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeRoles' -Default @()) | Where-Object { $_ -in $heldRoles }).Count -gt 0 -or
                    @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()) | Where-Object { @($members[$_]) -contains $holder.principalId }).Count -gt 0
                if (-not $included) { continue }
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
        $rows = @($evidence | Sort-Object Policy | ForEach-Object {
            [pscustomobject]@{
                Account   = $(if ($_.Name) { $_.Name } else { $_.Principal })
                Policy    = $_.Policy
                Exclusion = $(if ($_.GroupExclusionUncertain) { 'Only through a group, confirm' } else { 'Not excluded' })
            }
        })
        $affected = @($evidence | ForEach-Object { [pscustomobject]@{ id = $_.Principal; displayName = $(if ($_.Name) { $_.Name } else { $_.Principal }) } })
        $accountCount = @($evidence | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
        $policyCount = @($evidence | ForEach-Object { [string]$_.Policy } | Select-Object -Unique).Count
        $accountText = "$(Format-CAInvCount $accountCount 'synchronization account') $(if ($accountCount -eq 1) { 'is' } else { 'are' })"
        $expected = 'Every account with the Directory Synchronization Accounts role is excluded from every policy that restricts sign-in. Exclude the role itself, not the replaceable account.'
        if (@($evidence | Where-Object { -not $_.GroupExclusionUncertain }).Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$accountText not excluded from $(Format-CAInvCount $policyCount 'policy' 'policies') that $(if ($policyCount -eq 1) { 'restricts' } else { 'restrict' }) sign-in, so directory synchronization can be blocked." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        if ($evidence.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary "$accountText excluded from $(Format-CAInvCount $policyCount 'policy' 'policies') only through a group, which this check cannot confirm." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $holders.Count 'synchronization account') $(if ($holders.Count -eq 1) { 'is' } else { 'are' }) excluded from, or not included in, every enabled policy that restricts sign-in." -Evidence $holders
    }
    catch { Complete-CAInvTest -Investigate -Summary "Sync-account exclusion data unavailable: $($_.Exception.Message)" }
}
