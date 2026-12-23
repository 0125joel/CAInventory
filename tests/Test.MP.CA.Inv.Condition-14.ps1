function Test-MpCAInvCondition14 {
    [MaesterTest(Id='MP.CA.Inv.Condition-14',Title='MFA every time for Intune enrollment',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='devices',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1098.005',Control='cis-m365:5.2.2.11',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/intune/device-enrollment/configure-multifactor-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -SkipReason 'No Intune license' -Summary 'Intune Plan 1 capability was not detected, so there is no Intune enrollment to protect.' }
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
        $expected = 'Every enabled user is included, and not excluded, by a policy that is on, targets Microsoft Intune Enrollment or all resources, requires MFA with sign-in frequency every time (or blocks access) and sets no risk, location, platform, client app or device filter condition. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0) {
            $relevant = @($onApp | Where-Object { (Test-NamesEnrollment $_) -or (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-EveryTime $_) } | Sort-Object displayName)
            $summary = 'MFA is not required every time for Intune enrollment.'
            if ($narrowed.Count -gt 0) {
                $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA every time or blocks access' -Plural 'require MFA every time or block access'
                $summary = "$summary $($finding.Summary)"
            }
            elseif ($relevant.Count -eq 0) { $summary = "$summary No policy that targets the app or all resources requires MFA or sign-in frequency every time." }
            else { $summary = "$summary No policy that is on has both MFA and sign-in frequency every time for all modern sign-ins; the table says what each one misses." }
            foreach ($policy in @($relevant | Where-Object { (Test-NamesEnrollment $_) -and (Test-CAInvPolicyEnabled $_) -and $_ -notin $narrowed })) {
                $summary = "$summary '$($policy.displayName)' is missing: $(Get-Missing $policy)."
            }
            $rows = @($relevant | ForEach-Object { Get-EnrollmentRow $_ })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects $relevant -AffectedObjectType ConditionalAccess -Evidence $relevant
        }
        $compliant = @($qualifying | Where-Object { Test-CompliantDevice $_ }).Count
        $compliantNote = " $compliant of $(Format-CAInvCount $qualifying.Count 'counted policy' 'counted policies') also $(if ($compliant -eq 1) { 'requires' } else { 'require' }) a compliant device."
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
        if ($coverage.Verdict -ne 'Passed') {
            $coverage.Summary = "$($coverage.Summary)$compliantNote"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'MFA is not required every time for every user who enrolls a device in Intune.' -Expected $expected -AffectedObjects $qualifying
        }
        $byName = @($qualifying | Where-Object { Test-NamesEnrollment $_ })
        $allNote = if ($byName.Count -eq 0) { ' Only policies for all resources cover the app; CIS asks for a policy that names Microsoft Intune Enrollment.' } else { '' }
        Complete-CAInvTest -Passed $true -Summary "MFA every time, or a block, applies to Intune enrollment for every user, through $(Format-CAInvCount $qualifying.Count 'policy' 'policies').$($coverage.Note)$compliantNote$allNote$(Get-CAInvExcludedApplicationNote -Policies $qualifying)" -Table $(if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { Get-EnrollmentRow $_ }) }) -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether Intune enrollment asks for MFA every time could not be checked: $($_.Exception.Message)" }
}
