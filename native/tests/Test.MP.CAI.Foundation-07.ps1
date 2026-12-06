function Test-MpCaiFoundation07 {
    [MaesterTest(Id='MP.CAI.Foundation-07',Title="'All users' without exclusions",Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $exposed = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $apps = @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $stepUps = @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
            if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
            $include = @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            $exclusions = @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) +
                @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()) +
                @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())
            if ($include -contains 'All' -and $exclusions.Count -eq 0) { $policy }
        })
        if ($exposed.Count -eq 0) {
            return Complete-CaiTest -Passed $true -Summary 'No enabled sign-in-restricting all-users policy has zero user/group/role exclusions. This does not verify emergency-account exclusions.' -Evidence $policies
        }
        $emergency = @(Read-CaiEmergencyAccount)
        if ($emergency.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'All-users policies have no exclusions. Configure the emergency-account set before confirming lockout exposure.' -Evidence $exposed
        }
        Complete-CaiTest -Passed $false -Summary 'Confirmed emergency accounts are included in enabled all-users sign-in policies with no exclusions.' -Evidence $exposed
    }
    catch { Complete-CaiTest -Investigate -Summary "Exclusion data unavailable: $($_.Exception.Message)" }
}
