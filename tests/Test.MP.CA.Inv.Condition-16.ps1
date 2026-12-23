function Test-MpCAInvCondition16 {
    [MaesterTest(Id='MP.CA.Inv.Condition-16',Title='Idle session timeout of 3 hours or less for Microsoft 365 web apps',Product='microsoft-365',RelatedProduct='entra',Feature='organization-settings',Area='authentication',ResourceType='Tenant',Severity='Low',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Control=('cis-m365:1.3.2','nist-800-53-r5:AC-12'),Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/microsoft-365/admin/manage/idle-session-timeout-web-apps',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $timeouts = @(Read-CAInvGraph 'policies/activityBasedTimeoutPolicies')
        $default = @($timeouts | Where-Object { (Get-CAInvProperty $_ 'isOrganizationDefault' $false) -eq $true }) | Select-Object -First 1
        $applications = @()
        $readable = $true
        if ($default) {
            $definitions = @(Get-CAInvProperty $default 'definition' @() | Where-Object { $_ })
            if ($definitions.Count -eq 0) { $readable = $false }
            foreach ($definition in $definitions) {
                try { $parsed = ConvertFrom-Json -InputObject ([string]$definition) -ErrorAction Stop }
                catch { $readable = $false; continue }
                $body = Get-CAInvProperty $parsed 'ActivityBasedTimeoutPolicy' $null
                if ($null -eq $body) { $readable = $false; continue }
                $applications += @(Get-CAInvProperty $body 'ApplicationPolicies' @() | Where-Object { $_ })
            }
        }
        $entry = @($applications | Where-Object { [string](Get-CAInvProperty $_ 'ApplicationId' '') -eq 'default' }) | Select-Object -First 1
        $timeout = [timespan]::Zero
        if ($entry -and (-not [timespan]::TryParse([string](Get-CAInvProperty $entry 'WebSessionIdleTimeout' ''), [cultureinfo]::InvariantCulture, [ref]$timeout) -or $timeout -le [timespan]::Zero)) { $readable = $false }
        if (-not $readable) {
            return Complete-CAInvTest -Skipped -SkipReason 'Timeout not readable' -Summary 'The idle session timeout of the organization default policy could not be read, or it is not above zero.' -Evidence $timeouts
        }
        $rows = @($applications | ForEach-Object {
            $appId = [string](Get-CAInvProperty $_ 'ApplicationId' '')
            [pscustomobject]@{
                Application = switch ($appId) { 'default' { 'Microsoft 365 web apps' } 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c' { 'Azure portal (shown, not judged)' } default { $appId } }
                'Idle session timeout' = [string](Get-CAInvProperty $_ 'WebSessionIdleTimeout' '')
            }
        })
        $limit = [timespan]::FromHours(3)
        $duration = if (-not $entry) { '' } elseif ($timeout.Ticks % [timespan]::TicksPerHour -eq 0) { Format-CAInvCount ([int]$timeout.TotalHours) 'hour' } else { $timeout.ToString('c') }
        $expected = 'The organization default sets an idle session timeout of 3 hours or less for the Microsoft 365 web apps, or every user needs a managed device for all resources.'
        if ($entry -and $timeout -le $limit) {
            return Complete-CAInvTest -Passed $true -Summary "Inactive users are signed out of the Microsoft 365 web apps after $duration." -Table $rows -Evidence $timeouts
        }
        $finding = if ($entry) { "The idle session timeout of the Microsoft 365 web apps is $duration, which is longer than 3 hours." }
            else { 'No idle session timeout is set for the Microsoft 365 web apps.' }

        # A user who needs a managed device has no session on an unmanaged device, so only now are policies and users read.
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # All resources, without an exclusion of the services behind the web apps: Exchange, SharePoint and Teams.
        $services = @('All', '00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe')
        $access = Get-CAInvUnmanagedAccessPolicy -Policies $policies -Application $services
        $restrictions = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Get-CAInvProperty $_ 'sessionControls.applicationEnforcedRestrictions.isEnabled' $false) })
        $restrictionText = if ($restrictions.Count -eq 0) { ' No policy that is on uses app-enforced restrictions, so a timeout applies to every device.' }
            else { " $(Format-CAInvCount $restrictions.Count 'policy that is on uses' 'policies that are on use') app-enforced restrictions." }
        $inactive = @($policies | Where-Object {
            -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All') -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None' -and
            @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -eq 0
        })
        $inactiveText = if ($inactive.Count -gt 0) { " Not counted because $(if ($inactive.Count -eq 1) { 'it is' } else { 'they are' }) off or report-only: $(@($inactive | ForEach-Object { "'$($_.displayName)'" }) -join ', ')." } else { '' }
        # Policies per device platform count together when no platform is left out.
        $slices = @(Get-CAInvPlatformSlice -Policies $access.ProvenPlatform)
        $allSlices = @(Get-CAInvPlatformSlice -Policies @(@($access.ProvenPlatform) + @($access.UnclearPlatform)))
        $slicePolicies = @($slices | ForEach-Object { $_.Policies } | Sort-Object id -Unique)
        $toJudge = @(@($access.Unclear) + @(if ($allSlices.Count -gt 0) { $access.UnclearPlatform }))
        if ($access.Proven.Count -eq 0 -and $access.Unclear.Count -eq 0 -and $allSlices.Count -eq 0) {
            $summary = "$finding No policy that is on keeps every user away from all resources on unmanaged devices."
            $table = $rows
            if ($access.Narrowed.Count -gt 0) {
                $narrowed = Get-CAInvNarrowedFinding -Policies $access.Narrowed -Allow DeviceFilter -Singular 'blocks access or requires a managed device' -Plural 'block access or require a managed device'
                $summary = "$summary $($narrowed.Summary)"
                $table = $narrowed.Rows
            }
            return Complete-CAInvTest -Passed $false -Summary "$summary$inactiveText$restrictionText" -Table $table -Expected $expected -Evidence $timeouts
        }
        $users = @(Get-CAInvCoverageUser)
        $counted = @(@($access.Proven) + $slicePolicies)
        $coverage = if ($counted.Count -gt 0) { Get-CAInvUserCoverage -Policies $access.Proven -Users $users -Narrowed $access.Narrowed -Allow DeviceFilter -Slices $slices }
        if ($toJudge.Count -gt 0 -and (-not $coverage -or $coverage.Verdict -ne 'Passed')) {
            $counted = @(@($access.Proven) + $slicePolicies + $toJudge)
            $coverage = Get-CAInvUserCoverage -Policies @(@($access.Proven) + @($access.Unclear)) -Users $users -Narrowed $access.Narrowed -Allow DeviceFilter -Slices $allSlices
            if ($coverage.Verdict -eq 'Passed') {
                $judge = @($toJudge | ForEach-Object {
                    $row = Get-CAInvPolicyRow -Policy $_
                    $reach = Get-CAInvUnmanagedDeviceReach -Policy $_
                    [pscustomobject]@{
                        Policy = $row.Policy; State = $row.State
                        Judge = @(
                            if ($reach.Reach -ne 'All') { "whether the device filter keeps every unmanaged device in scope ($($reach.Mode): $($reach.Rule))" }
                            if (Test-CAInvPolicyFiltersAppsOut $_) { 'whether the application filter excludes Exchange, SharePoint or Teams' }
                        ) -join '; '
                    }
                })
                return Complete-CAInvTest -Investigate -Summary "$finding Whether every user needs a managed device depends on a filter that a person must judge.$inactiveText$restrictionText" -Table $judge -Expected $expected -AffectedObjects $toJudge -AffectedObjectType ConditionalAccess -Evidence $timeouts
            }
        }
        if ($coverage.Verdict -ne 'Passed') {
            $coverage.Summary = "$($coverage.Summary)$inactiveText$restrictionText"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead "$finding Not every user needs a managed device." -Expected $expected -AffectedObjects $counted
        }
        Complete-CAInvTest -Passed $true -Summary "$finding Every user needs a managed device for all resources, so nobody has a session on an unmanaged device.$($coverage.Note)$(Get-CAInvExcludedApplicationNote -Policies $counted)$restrictionText" -Table $(if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { $rows }) -AffectedObjects $counted -AffectedObjectType ConditionalAccess -Evidence $timeouts
    }
    catch { Complete-CAInvTest -Investigate -Summary "The idle session timeout could not be checked: $($_.Exception.Message)" }
}
