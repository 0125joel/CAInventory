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
        $access = Get-CAInvUnmanagedAccessPolicy -Policies $policies -Application $files
        $restrictingAny = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Test-Restriction $_) -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None' })
        $restricting = @($restrictingAny | Where-Object { Test-CAInvPolicyIncludesApplication -Policy $_ -Application $files })
        # A restriction on other apps leaves these files open: named, not counted.
        $elsewhere = @($restrictingAny | Where-Object { $_ -notin $restricting })
        $elsewhereText = if ($elsewhere.Count -gt 0) { " $(Format-CAInvCount $elsewhere.Count 'policy restricts' 'policies restrict') other resources, not SharePoint and OneDrive." } else { '' }
        $blocking = @($restricting | Where-Object {
            (Get-DefenderType $_) -eq 'blockDownloads' -and -not (Test-CAInvPolicyFiltersAppsOut $_) -and
            (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -eq 'All' -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter, ClientApps).Count -eq 0
        })
        $proven = @($blocking) + @($access.Proven | Where-Object { $_ -notin $blocking })
        # Policies per device platform count together when no platform is left out.
        $blockingPlatform = @($restricting | Where-Object {
            $_ -notin $blocking -and (Get-DefenderType $_) -eq 'blockDownloads' -and -not (Test-CAInvPolicyFiltersAppsOut $_) -and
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
        $inactiveText = if ($inactive.Count -gt 0) { " Not counted because $(if ($inactive.Count -eq 1) { 'it is' } else { 'they are' }) off or report-only: $(@($inactive | ForEach-Object { "'$($_.displayName)'" }) -join ', ')." } else { '' }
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
                    if (Test-CAInvPolicyFiltersAppsOut $Policy) { 'that the application filter does not exclude SharePoint and OneDrive' }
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
        # An extra fact only: it is read once, after the verdict is known, and never changes it.
        function Get-ActedText {
            $fact = Get-CAInvSignInFact -Query 'CloudAppEvents | where TimeGenerated > ago({days}d) | where AuditSource has "session control" | summarize Events = count(), Apps = dcount(Application)'
            if (-not $fact.Read -or $fact.Rows.Count -eq 0) { return '' }
            $events = [int](Get-CAInvProperty $fact.Rows[0] 'Events' 0)
            if ($events -le 0) { return '' }
            " Session controls acted on $(Format-CAInvCount $events 'event') in $(Format-CAInvCount ([int](Get-CAInvProperty $fact.Rows[0] 'Apps' 0)) 'app') in the last $($fact.Days) days, which does not prove coverage."
        }
        $expected = 'Every enabled user is covered by a policy that is on and blocks downloads from SharePoint and OneDrive in the browser on every unmanaged device, or keeps unmanaged devices away from them. A restriction that is set in Defender, SharePoint, Exchange or through a device filter is confirmed by a person.'
        if ($proven.Count -eq 0 -and $unclear.Count -eq 0 -and $slices.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "No policy that is on restricts downloads from SharePoint and OneDrive on unmanaged devices.$elsewhereText$inactiveText$(Get-ActedText)" -Expected $expected -Table @(@($elsewhere) + @($inactive) | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        }
        $users = @(Get-CAInvCoverageUser)
        $provenCoverage = if ($proven.Count -gt 0 -or $slices.Count -gt 0) { Get-CAInvUserCoverage -Policies $proven -Users $users -Allow DeviceFilter, ClientApps -Slices $slices }
        if ($provenCoverage -and $provenCoverage.Verdict -eq 'Passed') {
            $together = $slicePolicies
            $proof = @(@($proven) + $slicePolicies)
            return Complete-CAInvTest -Passed $true -Summary "Downloads on unmanaged devices are restricted for every user, through $(Format-CAInvCount $proof.Count 'policy' 'policies').$($provenCoverage.Note)$(Get-ActedText)" -Table $(if ($provenCoverage.Rows.Count -gt 0) { $provenCoverage.Rows } else { @($proof | ForEach-Object { Get-RestrictionRow $_ }) }) -AffectedObjects $proof -AffectedObjectType ConditionalAccess -Evidence $proof
        }
        $coverage = Get-CAInvUserCoverage -Policies @(@($proven) + @($unclear)) -Users $users -Allow DeviceFilter, ClientApps -Slices $slices
        $all = @(@($proven) + @($unclear) + @($slicePolicies | Where-Object { $_ -notin $unclear }))
        # A user whose coverage could not be read is not a judgement for a person, and a confirmation must not hide it.
        if (@($coverage.Unknown).Count -gt 0 -and $coverage.Covered -gt 0) { $coverage.Verdict = 'Skipped' }
        if ($coverage.Verdict -eq 'Skipped' -or ($coverage.Covered -eq 0 -and $coverage.Verdict -eq 'Failed')) {
            $acted = if ($coverage.Verdict -eq 'Failed') { Get-ActedText } else { '' }
            $coverage.Summary = "$($coverage.Summary)$elsewhereText$inactiveText$acted"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead $(if ($coverage.Verdict -eq 'Failed') { 'No user has downloads restricted on unmanaged devices.' } else { 'Whether downloads are restricted for every user could not be fully measured.' }) -Expected $expected -AffectedObjects $all
        }
        $provenCount = if ($provenCoverage) { $provenCoverage.Covered } else { 0 }
        $open = @($coverage.Uncovered).Count
        $openText = if ($open -gt 0) { " $(Format-CAInvCount $open 'user') $(if ($open -eq 1) { 'has' } else { 'have' }) no restriction at all." } else { '' }
        $found = "$provenCount of $(Format-CAInvCount $coverage.Total 'user') $(if ($provenCount -eq 1) { 'is' } else { 'are' }) proven covered.$openText$elsewhereText$inactiveText"
        $rows = @($all | ForEach-Object { Get-RestrictionRow $_ })
        $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Condition-17'
        if ($confirmation.Valid) {
            return Complete-CAInvTest -Passed $true -Summary "$found A person confirmed on $($confirmation.Date) that downloads on unmanaged devices are restricted. The confirmation is valid until $($confirmation.Expires).$(Get-ActedText)" -Table $rows -AffectedObjects $all -AffectedObjectType ConditionalAccess -Evidence $all
        }
        Complete-CAInvTest -Investigate -Summary "$found Confirm the rest.$($confirmation.Note)$(Get-ActedText)" -Table $rows -Expected $expected -AffectedObjects $all -AffectedObjectType ConditionalAccess -Evidence $all
    }
    catch { Complete-CAInvTest -Investigate -Summary "Download restrictions could not be read: $($_.Exception.Message)" }
}
