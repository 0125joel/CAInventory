function Test-MpCAInvDevice12 {
    [MaesterTest(Id='MP.CA.Inv.Device-12',Title='Unknown device platforms blocked',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-unknown-unsupported',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # Template: include any device, exclude the platforms the organization supports, block.
        $candidates = @($policies | Where-Object {
            (Test-CAInvPolicyBlocks $_) -and
            @(Get-CAInvProperty $_ 'conditions.platforms.includePlatforms' @()) -contains 'all' -and
            @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()) -notcontains 'all' -and
            @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        $enforced = @($candidates | Where-Object { Test-CAInvPolicyEnabled $_ })
        if ($enforced.Count -eq 0) {
            $why = if ($candidates.Count -gt 0) { "$($candidates.Count) matching policies exist but none is enabled (report-only or disabled)" } else { 'no policy exists' }
            return Complete-CAInvTest -Passed $false -Summary "Unknown and unsupported device platforms are not blocked: $why. Expected: all users, all resources, include any device platform, exclude the supported ones, block access." -Evidence $candidates
        }
        $excluded = @($enforced | ForEach-Object { Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @() } | Sort-Object -Unique)
        Complete-CAInvTest -Passed $true -Summary "$($enforced.Count) enabled policies block every device platform except $($excluded -join ', ') for all users on all resources. Whether the excluded list matches your supported platforms, exclusions (such as emergency accounts) and other conditions are not evaluated. Platform is read from user agent strings and can be spoofed, so pair it with a device compliance or app protection policy." -Evidence $enforced
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device platform blocking could not be assessed: $($_.Exception.Message)" }
}
