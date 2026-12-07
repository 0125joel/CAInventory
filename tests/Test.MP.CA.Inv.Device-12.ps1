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
        $enforced = @($candidates | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyAllClientApps $_) })
        if ($enforced.Count -eq 0) {
            $why = if ($candidates.Count -gt 0) { "$(Format-CAInvCount $candidates.Count 'matching policy' 'matching policies') $(if ($candidates.Count -eq 1) { 'exists' } else { 'exist' }) but none is on (report-only or off)" } else { 'no matching policy exists' }
            $rows = @($candidates | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; $row | Add-Member -NotePropertyName 'Excluded platforms' -NotePropertyValue @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()) -PassThru })
            return Complete-CAInvTest -Passed $false -Summary "Access from unknown and unsupported device platforms is not blocked: $why." -Table $rows -Expected 'An enabled policy for all users and all resources that includes any device platform, excludes the platforms you support and blocks access.' -AffectedObjects $candidates -AffectedObjectType ConditionalAccess -Evidence $candidates
        }
        $excluded = @($enforced | ForEach-Object { Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @() } | Sort-Object -Unique)
        $rows = @($enforced | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; $row | Add-Member -NotePropertyName 'Excluded platforms' -NotePropertyValue @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()) -PassThru })
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $enforced.Count 'enabled policy' 'enabled policies') block$(if ($enforced.Count -eq 1) { 's' }) every device platform except $($excluded -join ', ') for all users on all resources." -Table $rows -AffectedObjects $enforced -AffectedObjectType ConditionalAccess -Evidence $enforced
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device platform blocking could not be assessed: $($_.Exception.Message)" }
}
