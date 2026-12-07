function Test-MpCAInvFoundation07 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-07',Title="'All users' without exclusions",Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $exposed = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
            if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
            $clientAppTypes = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.clientAppTypes' -Default @())
            if ($clientAppTypes.Count -gt 0) {
                $legacyOnly = @('exchangeActiveSync','other')
                $modern = @($clientAppTypes | Where-Object { $_ -notin $legacyOnly })
                if ($modern.Count -eq 0) { continue }
            }
            $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            $exclusions = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())
            if ($include -contains 'All' -and $exclusions.Count -eq 0) { $policy }
        })
        if ($exposed.Count -gt 0) {
            $rows = @($exposed | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $exposed.Count 'enabled policy' 'enabled policies') $(if ($exposed.Count -eq 1) { 'includes' } else { 'include' }) all users without any exclusion, so every account, including any emergency account, is in scope." -Table $rows -Expected 'Every enabled policy that includes all users excludes at least your emergency accounts, directly or through a group.' -AffectedObjects $exposed -AffectedObjectType ConditionalAccess -Evidence $exposed
        }
        Complete-CAInvTest -Passed $true -Summary 'No enabled policy that restricts sign-in includes all users without exclusions.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Exclusion data unavailable: $($_.Exception.Message)" }
}
