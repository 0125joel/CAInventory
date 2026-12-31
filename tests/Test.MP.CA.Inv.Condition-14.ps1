function Test-MpCAInvCondition14 {
    [MaesterTest(Id='MP.CA.Inv.Condition-14',Title='MFA every time for Intune enrollment',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='devices',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1098.005',Control='cis-m365:5.2.2.11',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/intune/device-enrollment/configure-multifactor-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -SkipReason 'No Intune license' -Summary 'Intune Plan 1 capability was not detected, so there is no Intune enrollment to protect.' -Evidence $license -Fix (Get-CAInvLicenseFix -License 'Intune Plan 1') }
        $enrollment = 'd4ebce55-015a-49b5-a083-c84d1797ae8c'
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        function Test-NamesEnrollment($Policy) {
            @(Get-CAInvProperty $Policy 'conditions.applications.includeApplications' @()) -contains $enrollment
        }
        # True when only an application filter decides whether the policy reaches Intune enrollment.
        function Test-OnlyByFilter($Policy) { Test-CAInvPolicyMayIncludeApplication -Policy $Policy -Application $enrollment }
        function Test-EveryTime($Policy) {
            [bool](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false) -and
                [string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -eq 'everyTime'
        }
        # A policy for browsers or for apps counts together with one for the other, through the slices (E09).
        function Test-OnePart($Policy) {
            $types = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
            'all' -notin $types -and ('browser' -in $types) -ne ('mobileAppsAndDesktopClients' -in $types)
        }
        function Get-ClientSlice($Policies) {
            if (@($Policies | Where-Object { Test-OnePart $_ }).Count -gt 0) { Get-CAInvPolicySlice -Policies $Policies -ClientApp }
        }
        function Get-Whole($Policies) { $Policies | Where-Object { -not (Test-OnePart $_) } }
        function Test-CompliantDevice($Policy) {
            @(Get-CAInvProperty $Policy 'grantControls.builtInControls' @()) -contains 'compliantDevice'
        }
        function Get-Missing($Policy) {
            if (-not (Test-CAInvPolicyBlocks $Policy)) {
                $missing = @(
                    if (-not (Test-CAInvPolicyRequiresMfa -Policy $Policy)) { 'MFA' }
                    if (-not (Test-EveryTime $Policy)) { if (Test-CAInvSignInFrequencyKnown -Policy $Policy) { 'every time' } else { 'every time (the interval is not known)' } }
                )
                if ($missing.Count -gt 0) { return $missing -join ' and ' }
            }
            if ((Test-OnePart $Policy) -and @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow ClientApps).Count -eq 0) { return "nothing, for $(if ('browser' -in @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" }
            if (-not (Test-CAInvPolicyModernClients $Policy -IgnoreAuthenticationFlows)) { return 'all modern clients' }
            $narrowing = @(Get-CAInvPolicyNarrowing -Policy $Policy | ForEach-Object Label)
            if ($narrowing.Count -gt 0) { return "all sign-ins (narrowed by $($narrowing -join ', '))" }
            'nothing'
        }
        function Get-EnrollmentRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            [pscustomobject]@{
                Policy             = $row.Policy
                State              = $row.State
                Resources          = $(if (Test-NamesEnrollment $Policy) { 'Microsoft Intune Enrollment' } elseif ((Get-CAInvPolicyTarget -Policy $Policy).All) { 'All resources' } else { 'Chosen with an application filter' }) + $(if (Test-OnlyByFilter $Policy) { ' (only if its application filter keeps the app in)' })
                'Compliant device' = if (Test-CompliantDevice $Policy) { 'Yes' } else { 'No' }
                Missing            = if ((Get-Missing $Policy) -eq 'nothing' -and -not (Test-CAInvPolicyEnabled $Policy)) { 'only that the policy is on' } else { Get-Missing $Policy }
            }
        }
        $onApp = @($policies | Where-Object { (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $enrollment) -or (Test-OnlyByFilter $_) })
        # A block on all resources with another condition (location, device code) is not about enrollment, so it is
        # only named when it names the app.
        $candidates = @($onApp | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and ((Test-CAInvPolicyModernClients $_) -or (Test-OnePart $_)) -and
            ((Test-CAInvPolicyBlocks $_) -or ((Test-CAInvPolicyRequiresMfa -Policy $_) -and (Test-EveryTime $_)))
        })
        $qualifying = @($candidates | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow @(if (Test-OnePart $_) { 'ClientApps' })).Count -eq 0 })
        $openClient = @()
        if ($qualifying.Count -gt 0) { $null = Get-CAInvPolicySlice -Policies $qualifying -ClientApp -Missing ([ref]$openClient) }
        $narrowed = @($candidates | Where-Object { $_ -notin $qualifying -and (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $enrollment) -and (-not (Test-CAInvPolicyBlocks $_) -or (Test-NamesEnrollment $_)) })
        $expected = 'Every enabled user is covered by a policy that is on, targets Microsoft Intune Enrollment or all resources, and requires MFA every time or blocks access.'
        $link = [ordered]@{ 'Require MFA for Intune device enrollments' = 'https://learn.microsoft.com/en-us/intune/device-enrollment/configure-multifactor-authentication' }
        $enrollNote = 'For corporate Android devices and Apple automated enrollment, users need a second device or a Temporary Access Pass to complete MFA.'
        $weak = Get-CAInvWeakStrengthNote -Policies @($onApp | Where-Object { Test-CAInvPolicyEnabled $_ })
        $coverage = if ($qualifying.Count -gt 0) { Get-CAInvUserCoverage -Policies @(Get-Whole $qualifying) -Slices @(Get-ClientSlice $qualifying) -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed }
        # Policies that would count if their interval is every time. They decide only when no other policy covers everyone.
        $unsure = @($onApp | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and ((Test-CAInvPolicyModernClients $_) -or (Test-OnePart $_)) -and -not (Test-CAInvPolicyBlocks $_) -and (Test-CAInvPolicyRequiresMfa -Policy $_) -and
            -not (Test-CAInvSignInFrequencyKnown -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow @(if (Test-OnePart $_) { 'ClientApps' })).Count -eq 0
        })
        if ($unsure.Count -gt 0 -and (-not $coverage -or $coverage.Verdict -ne 'Passed')) {
            $maybe = Get-CAInvUserCoverage -Policies @(Get-Whole @($qualifying + $unsure)) -Slices @(Get-ClientSlice @($qualifying + $unsure)) -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
            $maybeRows = @(@($qualifying + $unsure) | ForEach-Object { Get-EnrollmentRow $_ })
            if ($maybe.Verdict -eq 'Passed') {
                # An application filter can decide as well. First leave out the policies with a filter that the others make up for.
                $either = @($qualifying + $unsure)
                $byFilter = @($either | Where-Object { Test-OnlyByFilter $_ })
                $needed = @(Get-CAInvDecidingPolicy -Policies @(Get-Whole $either) -Slices @(Get-ClientSlice $either) -Judge $byFilter -Users @(Get-CAInvCoverageUser))
                $either = @($either | Where-Object { $_ -notin $byFilter -or $_ -in $needed })
                $judge = @(Get-CAInvDecidingPolicy -Policies @(Get-Whole $either) -Slices @(Get-ClientSlice $either) -Judge @($unsure | Where-Object { $_ -in $either }) -Users @(Get-CAInvCoverageUser))
                # None is needed when only emergency accounts are left, but then no policy proves it either.
                if ($judge.Count -eq 0) { $judge = @($unsure | Where-Object { $_ -notin $byFilter }) }
                if ($judge.Count -eq 0) { $judge = @($unsure); $needed = @($byFilter) }
                $needed = @($needed | Where-Object { $_ -notin $unsure -or $_ -in $judge })
                return Complete-CAInvIntervalReview -Policy $judge -FilterPolicy $needed -Resource 'Microsoft Intune Enrollment' -Lead 'Intune enrollment asks for MFA every time' -Limit 'Every time' -PolicyTable $maybeRows -Table $maybe.ShortRows -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence @($qualifying + $unsure)); users = @($maybe.Evidence) }) -Link $link
            }
            if ($maybe.Verdict -eq 'Skipped') {
                return Complete-CAInvUserCoverage -Coverage $maybe -Lead 'MFA is not required every time for every user who enrolls a device in Intune.' -Expected $expected -AffectedObjects @($qualifying + $unsure) -PolicyTable $maybeRows -Link $link
            }
        }
        if ($qualifying.Count -eq 0) {
            $relevant = @($onApp | Where-Object { (Test-NamesEnrollment $_) -or (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-EveryTime $_) } | Sort-Object displayName)
            $facts = [ordered]@{}
            if ($relevant.Count -eq 0) { $facts['Policies'] = 'None that targets the app or all resources requires MFA or sign-in frequency every time.' }
            if ($weak) { $facts['Authentication strength'] = $weak }
            $summary = 'MFA is not required every time for Intune enrollment.'
            if ($narrowed.Count -gt 0) { $summary = "$summary $(Format-CAInvCount $narrowed.Count 'policy requires' 'policies require') MFA every time or blocks access, but only for part of the sign-ins." }
            elseif ($relevant.Count -gt 0) { $summary = "$summary No policy that is on has both MFA and sign-in frequency every time for all modern sign-ins." }
            $rows = @($relevant | ForEach-Object { Get-EnrollmentRow $_ })
            $lacking = @($relevant | Where-Object { (Test-NamesEnrollment $_) -and (Test-CAInvPolicyEnabled $_) -and $_ -notin $narrowed -and -not (Test-CAInvPolicyBlocks $_) })
            $ready = @($relevant | Where-Object { -not (Test-CAInvPolicyEnabled $_) -and (Get-Missing $_) -eq 'nothing' -and -not (Test-OnlyByFilter $_) })
            $settings = [ordered]@{
                'Users, include'              = 'All users'
                'Users, exclude'              = 'Emergency accounts'
                'Target resources'            = 'Select resources: Microsoft Intune Enrollment'
                'Grant'                       = 'Require multifactor authentication, or an authentication strength'
                'Session > Sign-in frequency' = 'Every time'
            }
            $fix = if ($narrowed.Count -eq 0 -and $lacking.Count -gt 0) {
                $target = $lacking[0]
                $missing = Get-Missing $target
                # Learn: a compliant device does not block Intune enrollment. Another control, such as a hybrid joined device, can.
                $others = @(Get-CAInvProperty $target 'grantControls.builtInControls' @() | Where-Object { $_ -and $_ -ne 'mfa' })
                # Learn (Custom controls): a custom control does not work during Intune enrollment, so requiring it as well locks people out.
                $custom = @(Get-CAInvProperty $target 'grantControls.customAuthenticationFactors' @() | Where-Object { $_ })
                $all = $custom.Count -eq 0 -and @($others | Where-Object { $_ -ne 'compliantDevice' }).Count -eq 0
                $limits = @(Get-CAInvPolicyNarrowing -Policy $target | ForEach-Object Label)
                Format-CAInvFix -Goal "complete $(Format-CAInvFixName @($target.displayName)), which names Microsoft Intune Enrollment." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    Get-CAInvWeakStrengthNote -Policies @($target) -Step -Other $(if ($all) { 'Also choose **Require all the selected controls**.' } else { 'Clear the other controls that are chosen: a phone or a new device often cannot meet them during enrollment.' })
                    if ($missing -match 'MFA' -and -not (Test-CAInvPolicyWeakStrength -Policy $target)) {
                        $both = if ([string](Get-CAInvProperty $target 'grantControls.operator' '') -eq 'OR' -and ($others.Count + $custom.Count -gt 0 -or @(Get-CAInvProperty $target 'grantControls.termsOfUse' @() | Where-Object { $_ }).Count -gt 0)) {
                            if ($all) { ', and choose **Require all the selected controls**' }
                            else { ', and clear the other controls: a phone or a new device often cannot meet them during enrollment' }
                        }
                        "Under **Grant**, select **Require multifactor authentication** or an authentication strength$both."
                    }
                    if ($limits.Count -gt 0) { "The policy also applies to only part of the sign-ins ($($limits -join ', ')). Take that condition out as well." }
                    if ($missing -match 'every time') { 'Under **Session** > **Sign-in frequency**, select **Every time**.' }
                    if ($missing -eq 'all modern clients') { 'Under **Conditions** > **Client apps**, include both browser and mobile and desktop clients, or set no client app condition.' }
                    'Save, and use **What If** for one user who enrolls devices.'
                ) -WatchOut $enrollNote -Link $link
            }
            else {
                Get-CAInvPolicyFix -Goal 'create a policy that asks for MFA at every Intune enrollment.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -Ready @($ready | ForEach-Object displayName) -First $(if ($narrowed.Count -eq 0 -and $ready.Count -eq 0) { 'If **Microsoft Intune Enrollment** cannot be selected, an administrator adds it first: `New-MgServicePrincipal -AppId d4ebce55-015a-49b5-a083-c84d1797ae8c`.' }) -WatchOut $enrollNote -Link $link
            }
            $raw = @([pscustomobject]@{ policiesRead = $policies.Count; policies = @(Get-CAInvPolicyEvidence $relevant) })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $relevant -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        $compliant = @($qualifying | Where-Object { Test-CompliantDevice $_ }).Count
        $facts = [ordered]@{ 'Compliant device' = "$compliant of $(Format-CAInvCount $qualifying.Count 'counted policy' 'counted policies') also $(if ($compliant -eq 1) { 'requires' } else { 'require' }) a compliant device." }
        if ($weak -and $coverage.Verdict -ne 'Passed') { $facts['Authentication strength'] = $weak }
        $policyRows = @($qualifying | ForEach-Object { Get-EnrollmentRow $_ })
        if ($coverage.Verdict -ne 'Passed') {
            $lead = 'MFA is not required every time for every user who enrolls a device in Intune.'
            $more = @{}
            if ($openClient.Count -gt 0) {
                $openApps = if ('apps' -in $openClient) { 'Mobile apps and desktop clients' } else { 'Browser' }
                $doneApps = if ('apps' -in $openClient) { 'browsers' } else { 'mobile apps and desktop clients' }
                # The policies that are there must cover every user alone (A1). Otherwise the normal conclusion and a new policy.
                $half = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
                if ($half.Verdict -eq 'Passed') {
                    $lead = "Intune enrollment asks for MFA every time, or is blocked, only for $doneApps."
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'also ask for MFA at every Intune enrollment for the other client apps.' -Settings ([ordered]@{
                                    'Users, include'              = 'All users'
                                    'Users, exclude'              = 'Emergency accounts'
                                    'Target resources'            = 'Select resources: Microsoft Intune Enrollment'
                                    'Conditions > Client apps'    = $openApps
                                    'Grant'                       = 'Require multifactor authentication, or an authentication strength'
                                    'Session > Sign-in frequency' = 'Every time'
                                }) -WatchOut $enrollNote -Link $link) }
                }
                else {
                    $more = @{ Fix = (Get-CAInvPolicyFix -Goal 'create a policy that asks for MFA at every Intune enrollment.' -Settings ([ordered]@{
                                    'Users, include'              = 'All users'
                                    'Users, exclude'              = 'Emergency accounts'
                                    'Target resources'            = 'Select resources: Microsoft Intune Enrollment'
                                    'Grant'                       = 'Require multifactor authentication, or an authentication strength'
                                    'Session > Sign-in frequency' = 'Every time'
                                }) -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $enrollNote -Link $link) }
                }
            }
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead $lead -Expected $expected -AffectedObjects $qualifying -PolicyTable $policyRows -Fact $facts -WatchOut $enrollNote -Link $link @more
        }
        # Passed may not rest on a policy that only an application filter keeps on Intune enrollment.
        $filtered = @($qualifying | Where-Object { Test-OnlyByFilter $_ })
        $plain = @($qualifying | Where-Object { $_ -notin $filtered })
        if ($filtered.Count -gt 0 -and ($plain.Count -eq 0 -or (Get-CAInvUserCoverage -Policies @(Get-Whole $plain) -Slices @(Get-ClientSlice $plain) -Users @(Get-CAInvCoverageUser)).Verdict -ne 'Passed')) {
            return Complete-CAInvAppFilterReview -Policy $filtered -Lead 'Intune enrollment asks for MFA every time, or is blocked, for every user' -Resource 'Microsoft Intune Enrollment' -PolicyTable $policyRows -Table $coverage.ShortRows -Fact $facts -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $qualifying); users = @($coverage.Evidence) }) -Link $link
        }
        if (@($qualifying | Where-Object { Test-NamesEnrollment $_ }).Count -eq 0) { $facts['Application'] = 'Only policies for all resources cover the app; CIS asks for a policy that names Microsoft Intune Enrollment.' }
        $excluded = Get-CAInvExcludedApplicationNote -Policies $qualifying
        if ($excluded) { $facts['Excluded applications'] = $excluded.Trim() }
        Complete-CAInvTest -Passed $true -Summary "Intune enrollment asks for MFA every time, or is blocked, for every user. $($coverage.Count)" -PolicyTable $policyRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $qualifying); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether Intune enrollment asks for MFA every time could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
