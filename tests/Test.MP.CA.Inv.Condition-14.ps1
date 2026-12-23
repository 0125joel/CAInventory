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
        function Test-EveryTime($Policy) {
            [bool](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false) -and
                [string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -eq 'everyTime'
        }
        function Test-CompliantDevice($Policy) {
            @(Get-CAInvProperty $Policy 'grantControls.builtInControls' @()) -contains 'compliantDevice'
        }
        function Get-Missing($Policy) {
            if (-not (Test-CAInvPolicyBlocks $Policy)) {
                $missing = @(
                    if (-not (Test-CAInvPolicyRequiresMfa -Policy $Policy)) { 'MFA' }
                    if (-not (Test-EveryTime $Policy)) { 'every time' }
                )
                if ($missing.Count -gt 0) { return $missing -join ' and ' }
            }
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
                Resources          = if (Test-NamesEnrollment $Policy) { 'Microsoft Intune Enrollment' } else { 'All resources' }
                'Compliant device' = if (Test-CompliantDevice $Policy) { 'Yes' } else { 'No' }
                Missing            = if ((Get-Missing $Policy) -eq 'nothing' -and -not (Test-CAInvPolicyEnabled $Policy)) { 'only that the policy is on' } else { Get-Missing $Policy }
            }
        }
        $onApp = @($policies | Where-Object { Test-CAInvPolicyIncludesApplication -Policy $_ -Application $enrollment })
        # A block on all resources with another condition (location, device code) is not about enrollment, so it is
        # only named when it names the app.
        $candidates = @($onApp | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_) -and
            ((Test-CAInvPolicyBlocks $_) -or ((Test-CAInvPolicyRequiresMfa -Policy $_) -and (Test-EveryTime $_)))
        })
        $qualifying = @($candidates | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($candidates | Where-Object { $_ -notin $qualifying -and (-not (Test-CAInvPolicyBlocks $_) -or (Test-NamesEnrollment $_)) })
        $expected = 'Every enabled user is covered by a policy that is on, targets Microsoft Intune Enrollment or all resources, and requires MFA every time or blocks access.'
        $link = [ordered]@{ 'Require MFA for Intune device enrollments' = 'https://learn.microsoft.com/en-us/intune/device-enrollment/configure-multifactor-authentication' }
        $enrollNote = 'For corporate Android devices and Apple automated enrollment, users need a second device or a Temporary Access Pass to complete MFA.'
        if ($qualifying.Count -eq 0) {
            $relevant = @($onApp | Where-Object { (Test-NamesEnrollment $_) -or (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-EveryTime $_) } | Sort-Object displayName)
            $facts = [ordered]@{}
            if ($relevant.Count -eq 0) { $facts['Policies'] = 'None that targets the app or all resources requires MFA or sign-in frequency every time.' }
            $summary = 'MFA is not required every time for Intune enrollment.'
            if ($narrowed.Count -gt 0) { $summary = "$summary $(Format-CAInvCount $narrowed.Count 'policy requires' 'policies require') MFA every time or blocks access, but only for part of the sign-ins." }
            elseif ($relevant.Count -gt 0) { $summary = "$summary No policy that is on has both MFA and sign-in frequency every time for all modern sign-ins." }
            $rows = @($relevant | ForEach-Object { Get-EnrollmentRow $_ })
            $lacking = @($relevant | Where-Object { (Test-NamesEnrollment $_) -and (Test-CAInvPolicyEnabled $_) -and $_ -notin $narrowed -and -not (Test-CAInvPolicyBlocks $_) })
            $ready = @($relevant | Where-Object { -not (Test-CAInvPolicyEnabled $_) -and (Get-Missing $_) -eq 'nothing' })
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
                Format-CAInvFix -Goal "complete $(Format-CAInvFixName @($target.displayName)), which names Microsoft Intune Enrollment." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    if ($missing -match 'MFA') {
                        # Learn: a compliant device does not block Intune enrollment. Another control, such as a hybrid joined device, can.
                        $others = @(Get-CAInvProperty $target 'grantControls.builtInControls' @() | Where-Object { $_ -and $_ -ne 'mfa' })
                        # Learn (Custom controls): a custom control does not work during Intune enrollment, so requiring it as well locks people out.
                        $custom = @(Get-CAInvProperty $target 'grantControls.customAuthenticationFactors' @() | Where-Object { $_ })
                        $both = if ([string](Get-CAInvProperty $target 'grantControls.operator' '') -eq 'OR' -and ($others.Count + $custom.Count -gt 0 -or @(Get-CAInvProperty $target 'grantControls.termsOfUse' @() | Where-Object { $_ }).Count -gt 0)) {
                            if ($custom.Count -eq 0 -and @($others | Where-Object { $_ -ne 'compliantDevice' }).Count -eq 0) { ', and choose **Require all the selected controls**' }
                            else { ', and clear the other controls: a phone or a new device often cannot meet them during enrollment' }
                        }
                        "Under **Grant**, select **Require multifactor authentication** or an authentication strength$both."
                    }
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
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
        $policyRows = @($qualifying | ForEach-Object { Get-EnrollmentRow $_ })
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'MFA is not required every time for every user who enrolls a device in Intune.' -Expected $expected -AffectedObjects $qualifying -PolicyTable $policyRows -Fact $facts -WatchOut $enrollNote -Link $link
        }
        if (@($qualifying | Where-Object { Test-NamesEnrollment $_ }).Count -eq 0) { $facts['Application'] = 'Only policies for all resources cover the app; CIS asks for a policy that names Microsoft Intune Enrollment.' }
        $excluded = Get-CAInvExcludedApplicationNote -Policies $qualifying
        if ($excluded) { $facts['Excluded applications'] = $excluded.Trim() }
        Complete-CAInvTest -Passed $true -Summary "Intune enrollment asks for MFA every time, or is blocked, for every user. $($coverage.Count)" -PolicyTable $policyRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $qualifying); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether Intune enrollment asks for MFA every time could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
