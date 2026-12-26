function Test-MpCAInvDevice12 {
    [MaesterTest(Id='MP.CA.Inv.Device-12',Title='Unknown device platforms blocked',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-unknown-unsupported',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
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
        $expected = 'A policy that is on blocks any device platform except the ones you support, for all users and all resources. Only emergency accounts and Directory Synchronization Accounts may be left out.'
        $link = [ordered]@{ 'Block unsupported platforms' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-unknown-unsupported' }
        $settings = [ordered]@{
            'Users, include'   = 'All users'
            'Users, exclude'   = 'Emergency accounts'
            'Target resources' = 'All resources'
            'Device platforms' = 'Include Any device, exclude the platforms you support'
            'Other conditions' = 'None'
            'Grant'            = 'Block access'
        }
        $spoof = 'The platform is read from what the app says and can be faked: also require a managed device or app protection.'
        function Get-Device12Row { param($policy) $row = Get-CAInvPolicyRow -Policy $policy; $row | Add-Member -NotePropertyName 'Excluded platforms' -NotePropertyValue @(Get-CAInvProperty $policy 'conditions.platforms.excludePlatforms' @()) -PassThru }
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow Platforms -Singular 'blocks unknown and unsupported device platforms' -Plural 'block unknown and unsupported device platforms'
            $fix = Get-CAInvPolicyFix -Goal 'block unknown and unsupported platforms at every sign-in.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $spoof -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Access from unknown and unsupported device platforms is not blocked at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $narrowed) -Fix $fix
        }
        if ($qualifying.Count -eq 0) {
            $on = @($matching | Where-Object { Test-CAInvPolicyEnabled $_ })
            $why = if ($on.Count -gt 0) {
                $condition = if (@($on | Where-Object { [string](Get-CAInvProperty $_ 'conditions.authenticationFlows.transferMethods' '') }).Count -gt 0) { 'Authentication flows' } else { 'Client apps' }
                "$(Format-CAInvCount $on.Count 'matching policy that is on does' 'matching policies that are on do') not cover every browser and app sign-in, because of the **$condition** condition"
            }
            elseif ($matching.Count -gt 0) { "$(Format-CAInvCount $matching.Count 'matching policy' 'matching policies') $(if ($matching.Count -eq 1) { 'exists' } else { 'exist' }) but none is on (report-only or off)" } else { 'no matching policy exists' }
            $rows = @($matching | ForEach-Object { Get-Device12Row $_ })
            $facts = [ordered]@{}
            if ($matching.Count -eq 0) { $facts['Policies'] = 'None blocks unknown and unsupported device platforms for all resources.' }
            $ready = @($matching | Where-Object { -not (Test-CAInvPolicyEnabled $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow Platforms).Count -eq 0 } | ForEach-Object displayName)
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that blocks unknown and unsupported device platforms.' -Settings $settings -Ready $ready -WatchOut $spoof -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Access from unknown and unsupported device platforms is not blocked: $why." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $matching -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $(if ($matching.Count -gt 0) { $matching } else { $policies })) -Fix $fix
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed -Allow Platforms
        $policyRows = @($qualifying | ForEach-Object { Get-Device12Row $_ })
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Block -Coverage $coverage -Lead 'Unknown and unsupported device platforms are not blocked for every user.' -Expected $expected -AffectedObjects $qualifying -PolicyTable $policyRows -Goal 'bring the users in the table under a policy that already blocks these platforms.' -WatchOut $spoof -Link $link -Permission $permission
        }
        # A block wins, so a platform is allowed only where every policy for the user leaves it out.
        $left = @($qualifying | ForEach-Object { Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @() | Sort-Object -Unique } | Group-Object | Sort-Object Name)
        $always = @($left | Where-Object Count -eq $qualifying.Count | ForEach-Object Name)
        $sometimes = @($left | Where-Object Count -lt $qualifying.Count | ForEach-Object Name)
        $facts = [ordered]@{ 'Platforms still allowed' = "$(if ($always.Count -gt 0) { $always -join ', ' } else { 'None that every policy leaves open' })." }
        if ($sometimes.Count -gt 0) { $facts['Allowed for part of the users'] = "$($sometimes -join ', '), only for users whom no other policy in the table blocks there." }
        $note = [string](Get-CAInvExcludedApplicationNote -Policies $qualifying)
        if ($note.Trim()) { $facts['Excluded applications'] = $note.Trim() }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $qualifying.Count 'policy' 'policies') that $(if ($qualifying.Count -eq 1) { 'is' } else { 'are' }) on block$(if ($qualifying.Count -eq 1) { 's' }) every unlisted device platform for every user.$($coverage.Note)" -PolicyTable $policyRows -Table $coverage.Rows -Fact $facts -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $qualifying); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device platform blocking could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
