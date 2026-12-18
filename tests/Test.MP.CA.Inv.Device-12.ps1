function Test-MpCAInvDevice12 {
    [MaesterTest(Id='MP.CA.Inv.Device-12',Title='Unknown device platforms blocked',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-unknown-unsupported',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # Template: include any device, exclude the platforms the organization supports, block.
        $matching = @($policies | Where-Object {
            (Test-CAInvPolicyBlocks $_) -and
            @(Get-CAInvProperty $_ 'conditions.platforms.includePlatforms' @()) -contains 'all' -and
            @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()) -notcontains 'all' -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All')
        })
        # Platforms are the point of this check; any other condition limits the policy to part of the sign-ins, so
        # such a policy does not count. Which users a policy targets does not matter: every enabled user must end up blocked.
        $enabled = @($matching | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_) })
        $qualifying = @($enabled | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow Platforms).Count -eq 0 })
        $narrowed = @($enabled | Where-Object { $_ -notin $qualifying })
        $expected = 'Every enabled user is included, and not excluded, by an enabled policy for all resources that includes any device platform, excludes the platforms you support, sets no other condition and blocks access. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow Platforms -Singular 'blocks unknown and unsupported device platforms' -Plural 'block unknown and unsupported device platforms'
            return Complete-CAInvTest -Passed $false -Summary "Access from unknown and unsupported device platforms is not blocked at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($qualifying.Count -eq 0) {
            $why = if ($matching.Count -gt 0) { "$(Format-CAInvCount $matching.Count 'matching policy' 'matching policies') $(if ($matching.Count -eq 1) { 'exists' } else { 'exist' }) but none is on (report-only or off)" } else { 'no matching policy exists' }
            $rows = @($matching | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; $row | Add-Member -NotePropertyName 'Excluded platforms' -NotePropertyValue @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()) -PassThru })
            return Complete-CAInvTest -Passed $false -Summary "Access from unknown and unsupported device platforms is not blocked: $why." -Table $rows -Expected $expected -AffectedObjects $matching -AffectedObjectType ConditionalAccess -Evidence $matching
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow Platforms
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Unknown and unsupported device platforms are not blocked for every user.' -Expected $expected -AffectedObjects $qualifying
        }
        $excluded = @($qualifying | ForEach-Object { Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @() } | Sort-Object -Unique)
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; $row | Add-Member -NotePropertyName 'Excluded platforms' -NotePropertyValue @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @()) -PassThru }) }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $qualifying.Count 'enabled policy' 'enabled policies') block$(if ($qualifying.Count -eq 1) { 's' }) every device platform except $($excluded -join ', ') for every user on all resources.$($coverage.Note)$(Get-CAInvExcludedApplicationNote -Policies $qualifying)" -Table $rows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device platform blocking could not be assessed: $($_.Exception.Message)" }
}
