function Test-MpCAInvCondition17 {
    [MaesterTest(Id='MP.CA.Inv.Condition-17',Title='Downloads on unmanaged devices restricted',Product='entra',RelatedProduct=('defender','sharepoint'),Feature='conditional-access',Area='data-protection',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1530',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # SharePoint Online, which also holds OneDrive.
        $files = '00000003-0000-0ff1-ce00-000000000000'
        function Get-DefenderType($Policy) {
            if (Get-CAInvProperty $Policy 'sessionControls.cloudAppSecurity.isEnabled' $false) { [string](Get-CAInvProperty $Policy 'sessionControls.cloudAppSecurity.cloudAppSecurityType' '') }
        }
        function Test-Restriction($Policy) {
            $types = @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
            ($types.Count -eq 0 -or $types -contains 'all' -or $types -contains 'browser') -and
            ((Get-DefenderType $Policy) -in 'blockDownloads', 'mcasConfigured' -or (Get-CAInvProperty $Policy 'sessionControls.applicationEnforcedRestrictions.isEnabled' $false))
        }
        $access = Get-CAInvUnmanagedAccessPolicy -Policies $policies -Application $files -Browser
        $restrictingAny = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-Restriction $_) -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None' })
        # An application filter can leave these files out or add them. The policy does not show which, so a person looks.
        $restricting = @($restrictingAny | Where-Object { (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $files) -or (Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application $files) })
        # A restriction on other apps leaves these files open: named, not counted.
        $elsewhere = @($restrictingAny | Where-Object { $_ -notin $restricting })
        $elsewhereText = if ($elsewhere.Count -gt 0) { "$(Format-CAInvCount $elsewhere.Count 'policy restricts' 'policies restrict') other resources, not SharePoint and OneDrive." } else { '' }
        $blocking = @($restricting | Where-Object {
            (Get-DefenderType $_) -eq 'blockDownloads' -and -not (Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application $files) -and
            (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -eq 'All' -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter, ClientApps).Count -eq 0
        })
        $proven = @($blocking) + @($access.Proven | Where-Object { $_ -notin $blocking })
        # Policies per device platform count together when no platform is left out.
        $blockingPlatform = @($restricting | Where-Object {
            $_ -notin $blocking -and (Get-DefenderType $_) -eq 'blockDownloads' -and -not (Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application $files) -and
            (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -eq 'All' -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter, ClientApps, Platforms).Count -eq 0
        })
        $slices = @(Get-CAInvPlatformSlice -Policies @($blockingPlatform + @($access.ProvenPlatform | Where-Object { $_ -notin $blockingPlatform })))
        $slicePolicies = @($slices | ForEach-Object { $_.Policies } | Sort-Object id -Unique)
        $together = @()
        # A block for part of the sign-ins (a country, a risk) says nothing about unmanaged devices, unless it has a device filter.
        $partial = @($access.Narrowed | Where-Object { -not (Test-CAInvPolicyBlocks $_) -or (Get-CAInvUnmanagedDeviceReach -Policy $_).Rule })
        # Not Select-Object -Unique: it sees all policy objects as the same value.
        $unclear = @($policies | Where-Object { $_ -notin $proven -and ($_ -in $restricting -or $_ -in $access.Unclear -or $_ -in $partial) })
        $inactive = @($policies | Where-Object {
            -not (Test-CAInvPolicyEnabled $_) -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None' -and
            ((Test-Restriction $_) -or ((Test-CAInvPolicyModernClients $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and
                (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $files) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -eq 0))
        })
        $inactiveText = if ($inactive.Count -gt 0) { "Off or report-only: $(@($inactive | ForEach-Object { "'$($_.displayName)'" }) -join ', ')." } else { '' }
        function Get-RestrictionRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            $type = Get-DefenderType $Policy
            $enforced = [bool](Get-CAInvProperty $Policy 'sessionControls.applicationEnforcedRestrictions.isEnabled' $false)
            $filter = Get-CAInvUnmanagedDeviceReach -Policy $Policy
            $routes = @(
                if ($type -eq 'blockDownloads') { 'Block downloads (Defender for Cloud Apps)' }
                if ($type -eq 'mcasConfigured') { 'Custom policy in Defender for Cloud Apps' }
                if ($enforced) { 'App-enforced restrictions' }
                if (Test-CAInvPolicyKeepsUnmanagedOut $Policy) { if (Test-CAInvPolicyBlocks $Policy) { 'Access blocked' } else { 'Managed device required' } }
            )
            $confirm = @(
                if ($Policy -notin $proven) {
                    if ($type -eq 'mcasConfigured') { 'the session policy in the Defender portal' }
                    if ($enforced) { 'the unmanaged device settings in the SharePoint and Exchange admin center' }
                    if (Test-CAInvPolicyMayIncludeApplication -Policy $Policy -Application $files) { 'that the application filter keeps SharePoint and OneDrive in the policy' }
                    if ($filter.Reach -ne 'All') { 'which unmanaged devices the device filter leaves in scope' }
                    $labels = @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow DeviceFilter, ClientApps | ForEach-Object Label)
                    if ($labels.Count -gt 0) { "the sign-ins left out by $($labels -join ', ')" }
                }
            )
            [pscustomobject]@{
                Policy = $row.Policy
                State = $row.State
                Route = $routes -join '; '
                Confirm = if ($Policy -in $proven) { 'Nothing, proven from Graph' } elseif ($Policy -in $together) { 'Nothing, proven together with the policies for the other platforms' } else { $confirm -join '; ' }
            }
        }
        $expected = 'Every enabled user is covered by a policy that is on and blocks downloads from SharePoint and OneDrive on unmanaged devices, or keeps those devices away. A person confirms restrictions that Graph does not show.'
        $link = [ordered]@{ 'Create session policies' = 'https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad' }
        $facts = [ordered]@{}
        if ($elsewhereText) { $facts['Other resources'] = $elsewhereText }
        if ($inactiveText) { $facts['Not counted'] = $inactiveText }
        function Write-ActedFact { $acted = Get-CAInvSessionControlFact; if ($acted) { $facts['Session controls'] = $acted.Trim() } }
        $settings = [ordered]@{
            'Users, include'                   = 'All users'
            'Users, exclude'                   = 'Emergency accounts'
            'Target resources'                 = 'Office 365'
            'Conditions > Filter for devices'  = 'Include: `device.isCompliant -ne True -and device.trustType -ne "ServerAD"`'
            'Session'                          = 'Use Conditional Access App Control: Block downloads'
        }
        if ($proven.Count -eq 0 -and $unclear.Count -eq 0 -and $slices.Count -eq 0) {
            Write-ActedFact
            $near = @(@($elsewhere) + @($inactive))
            $rows = @($near | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($_ -in $elsewhere) { 'No, other resources' } else { 'No, report-only or off' }) } })
            if ($rows.Count -eq 0) { $facts['Policies'] = 'None restricts downloads or keeps unmanaged devices away from SharePoint and OneDrive.' }
            $ready = @($inactive | Where-Object { (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $files) -and ((Get-DefenderType $_) -eq 'blockDownloads' -or (Test-CAInvPolicyKeepsUnmanagedOut $_)) })
            # A policy that is on is not widened: everybody in it would get the restriction on Office 365 at once.
            $first = if ($ready.Count -eq 0 -and $elsewhere.Count -gt 0) { "Leave $(Format-CAInvFixName @($elsewhere | ForEach-Object displayName)) as $(if ($elsewhere.Count -eq 1) { 'it is: it does' } else { 'they are: they do' }) not restrict SharePoint and OneDrive." }
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that blocks downloads on unmanaged devices.' -Settings $settings -First $first -Ready @($ready | ForEach-Object displayName) -WatchOut 'Block downloads needs a license for Defender for Cloud Apps. Without it, choose **Allow limited, web-only access** in the SharePoint admin center (**Policies** > **Access control** > **Unmanaged devices**), or require a compliant or hybrid joined device (`MP.CA.Inv.Device-14`).' -Link ([ordered]@{ 'Create session policies' = $link['Create session policies']; 'SharePoint and OneDrive unmanaged device access controls' = 'https://learn.microsoft.com/en-us/sharepoint/control-access-from-unmanaged-devices' })
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on restricts downloads from SharePoint and OneDrive on unmanaged devices.' -Expected $expected -Table $rows -Fact $facts -AffectedObjects $near -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policiesRead = $policies.Count; policies = @(Get-CAInvPolicyEvidence $near) }) -Fix $fix
        }
        $users = @(Get-CAInvCoverageUser)
        $provenCoverage = if ($proven.Count -gt 0 -or $slices.Count -gt 0) { Get-CAInvUserCoverage -Policies $proven -Users $users -Allow DeviceFilter, ClientApps -Slices $slices }
        if ($provenCoverage -and $provenCoverage.Verdict -eq 'Passed') {
            $together = $slicePolicies
            $proof = @(@($proven) + $slicePolicies)
            Write-ActedFact
            return Complete-CAInvTest -Passed $true -Summary "Downloads on unmanaged devices are restricted for every user. $($provenCoverage.Count)" -PolicyTable @($proof | ForEach-Object { Get-RestrictionRow $_ }) -Table $provenCoverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $proof -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $proof); users = @($provenCoverage.Evidence) }) -Fix 'Nothing to fix.'
        }
        $coverage = Get-CAInvUserCoverage -Policies @(@($proven) + @($unclear)) -Users $users -Allow DeviceFilter, ClientApps -Slices $slices
        $all = @(@($proven) + @($unclear) + @($slicePolicies | Where-Object { $_ -notin $unclear }))
        # Users are only added to a policy that restricts downloads. One that keeps unmanaged devices away would block them.
        $session = @($all | Where-Object { -not (Test-CAInvPolicyKeepsUnmanagedOut $_) })
        # A user whose coverage could not be read is not a judgement for a person, and a confirmation must not hide it.
        # A user who is proven to be open stays the result: that is a gap, whatever the others turn out to be.
        $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Condition-17'
        $notRead = @($coverage.Unknown).Count
        if ($notRead -gt 0 -and $coverage.Covered -gt 0 -and (@($coverage.Uncovered).Count -eq 0 -or $confirmation.Valid)) { $coverage.Verdict = 'Skipped' }
        elseif ($notRead -gt 0 -and $coverage.Covered -gt 0) { $facts['Not known'] = "For $(Format-CAInvCount $notRead 'user') a read failed; the table says which one." }
        $rows = @($all | ForEach-Object { Get-RestrictionRow $_ })
        if ($coverage.Verdict -eq 'Skipped' -or ($coverage.Covered -eq 0 -and $coverage.Verdict -eq 'Failed')) {
            if ($coverage.Verdict -eq 'Failed') { Write-ActedFact }
            return Complete-CAInvUserCoverage -CountedPolicy $session -Settings $settings -Coverage $coverage -Lead $(if ($coverage.Verdict -eq 'Failed' -and $notRead -gt 0) { 'Downloads on unmanaged devices are not restricted for every user.' } elseif ($coverage.Verdict -eq 'Failed') { 'No user has downloads restricted on unmanaged devices.' } else { 'Whether downloads are restricted for every user could not be fully measured.' }) -Expected $expected -AffectedObjects $all -PolicyTable $rows -Fact $facts -Goal 'bring the users in the table under a policy that restricts downloads.' -WatchOut $(if ($unclear.Count -gt 0) { 'Graph does not show every restriction. After the users are covered, a confirmation is still needed: `MP.CA.Inv.Condition-17=yyyy-MM-dd` in `CAInventory.ManualConfirmations`.' }) -Link $link
        }
        $provenCount = if ($provenCoverage) { $provenCoverage.Covered } else { 0 }
        $open = @($coverage.Uncovered).Count
        $found = "$provenCount of $(Format-CAInvCount $coverage.Total 'user') $(if ($provenCount -eq 1) { 'is' } else { 'are' }) proven covered."
        if ($open -gt 0) { $found = "$found $(Format-CAInvCount $open 'user') $(if ($open -eq 1) { 'has' } else { 'have' }) no restriction at all." }
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $all); users = @($coverage.Evidence) })
        # A confirmation is about what Graph does not show. A user without any restriction is shown, so it does not count for that user.
        if ($confirmation.Valid -and $open -eq 0) {
            $facts['Confirmation'] = "Valid until $($confirmation.Expires)."
            Write-ActedFact
            return Complete-CAInvTest -Passed $true -Summary "$found A person confirmed on $($confirmation.Date) that downloads on unmanaged devices are restricted." -PolicyTable $rows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $all -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
        }
        if ($confirmation.Valid) { $facts['Confirmation'] = "Valid until $($confirmation.Expires), but it does not count for a user without any restriction." }
        elseif ($confirmation.Note) { $facts['Confirmation'] = $confirmation.Note.Trim() }
        Write-ActedFact
        $steps = @(
            if ($open -gt 0) { Get-CAInvCoverageStep -Coverage $coverage -Policies $session -HasSettings | Where-Object { $_ -notlike 'Use **What If**' + '*' } }
            if ($unclear.Count -gt 0) { 'Check for each policy what the column Confirm names. It is fine when SharePoint and OneDrive cannot be downloaded from on an unmanaged device.' }
            if ($unclear.Count -gt 0) { 'If it is not, create a policy for **Office 365** with **Session** > **Use Conditional Access App Control** > **Block downloads**.' }
            if ($unclear.Count -gt 0) { 'Then add `"MP.CA.Inv.Condition-17=yyyy-MM-dd"` to `CAInventory.ManualConfirmations`, with today''s date.' } else { 'Run the test again.' }
        )
        $watch = @(if ($unclear.Count -gt 0) { 'The confirmation says that downloads are restricted for everyone, so give users without a restriction one first.' }) + @(Get-CAInvCoverageWatchOut -Coverage $coverage -WithStep | Select-Object -First 2)
        $goal = if ($unclear.Count -gt 0) { 'restrict downloads for every user, then confirm what Graph cannot show.' } else { 'restrict downloads for every user.' }
        $fix = Format-CAInvFix -Goal $goal -Steps $steps -Settings $(if (@($steps | Where-Object { $_ -like '*with the values in the table*' }).Count -gt 0) { $settings }) -WatchOut $watch -Link $link
        Complete-CAInvTest -Investigate -Summary $found -PolicyTable $rows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -Expected $expected -AffectedObjects $all -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether downloads on unmanaged devices are restricted could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
