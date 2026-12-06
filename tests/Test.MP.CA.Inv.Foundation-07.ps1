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
            return Complete-CAInvTest -Passed $false -Summary "$($exposed.Count) enabled all-users sign-in policies have no user, group or role exclusions, so every account, including any emergency account, is in scope." -Evidence $exposed
        }
        Complete-CAInvTest -Passed $true -Summary 'No enabled sign-in-restricting all-users policy has zero user/group/role exclusions. Legacy-only policies (exchangeActiveSync and other) are not counted. This does not verify emergency-account exclusions.' -Evidence $policies
    }
    catch { Complete-CAInvTest -Investigate -Summary "Exclusion data unavailable: $($_.Exception.Message)" }
}
