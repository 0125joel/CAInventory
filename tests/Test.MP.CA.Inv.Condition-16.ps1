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
            return Complete-CAInvTest -Investigate -Undecided -Summary 'The idle session timeout of the organization default policy could not be read, or it is not above zero.' -Evidence $timeouts -Fix (Format-CAInvFix -Goal 'give the check a timeout it can read.' -Steps 'Go to **Settings** > **Org settings** > **Security & privacy** > **Idle session timeout** in the Microsoft 365 admin center.', 'Select a timeout of 3 hours or less and save.', 'Run the test again.')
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
            return Complete-CAInvTest -Passed $true -Summary "Inactive users are signed out of the Microsoft 365 web apps after $duration." -Table $rows -Evidence $timeouts -Fix 'Nothing to fix.'
        }
        $fix = Format-CAInvFix -Goal 'sign inactive users out of the Microsoft 365 web apps within 3 hours.' -Steps @(
            'In the [Microsoft 365 admin center](https://admin.microsoft.com), go to **Settings** > **Org settings** > **Security & privacy** > **Idle session timeout**.'
            'Turn it on. The first time this takes a Global Administrator; later a Security, Application or Cloud Application Administrator can change it.'
            'Select 3 hours or less and save.'
        ) -Settings ([ordered]@{ 'Idle session timeout' = '3 hours or less' }) -WatchOut 'It applies to the whole organization: users get a warning and are then signed out of all Microsoft 365 web apps in that browser.', 'For unmanaged devices only, also add a policy for **Office 365**, client app **Browser**, with **Use app enforced restrictions**.' -Link ([ordered]@{ 'Idle session timeout for Microsoft 365' = 'https://learn.microsoft.com/en-us/microsoft-365/admin/manage/idle-session-timeout-web-apps' })
        $finding = if ($entry) { "The idle session timeout of the Microsoft 365 web apps is $duration, which is longer than 3 hours." }
            else { 'No idle session timeout is set for the Microsoft 365 web apps.' }

        # A user who needs a managed device has no session on an unmanaged device, so only now are policies and users read.
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # All resources, without an exclusion of the services behind the web apps: Exchange, SharePoint and Teams.
        $services = @('All', '00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe')
        # The web apps run in the browser, so a policy for only the browser is enough.
        $access = Get-CAInvUnmanagedAccessPolicy -Policies $policies -Application $services -Browser
        $restrictions = @($policies | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Get-CAInvProperty $_ 'sessionControls.applicationEnforcedRestrictions.isEnabled' $false) })
        $restrictionText = if ($restrictions.Count -eq 0) { 'No policy that is on uses app-enforced restrictions, so a timeout applies to every device.' }
            else { "$(Format-CAInvCount $restrictions.Count 'policy that is on uses' 'policies that are on use') app-enforced restrictions." }
        $inactive = @($policies | Where-Object {
            -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All') -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None' -and
            @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -eq 0
        })
        $facts = [ordered]@{}
        if ($inactive.Count -gt 0) { $facts['Not counted'] = "Off or report-only: $(@($inactive | ForEach-Object { "'$($_.displayName)'" }) -join ', ')." }
        $facts['App-enforced restrictions'] = $restrictionText
        function Get-Raw($Items, $Users) {
            $used = @($policies | Where-Object { $_ -in $Items -or $_ -in $inactive -or $_ -in $restrictions })
            @([pscustomobject]@{ timeoutPolicies = $timeouts; policies = @(Get-CAInvPolicyEvidence $used); users = @($Users) })
        }
        # Policies per device platform count together when no platform is left out.
        $slices = @(Get-CAInvPlatformSlice -Policies $access.ProvenPlatform)
        $allSlices = @(Get-CAInvPlatformSlice -Policies @(@($access.ProvenPlatform) + @($access.UnclearPlatform)))
        $slicePolicies = @($slices | ForEach-Object { $_.Policies } | Sort-Object id -Unique)
        $toJudge = @(@($access.Unclear) + @(if ($allSlices.Count -gt 0) { $access.UnclearPlatform }))
        if ($access.Proven.Count -eq 0 -and $access.Unclear.Count -eq 0 -and $allSlices.Count -eq 0) {
            $summary = "$finding No policy that is on keeps every user away from all resources on unmanaged devices."
            $policyRows = @()
            if ($access.Narrowed.Count -gt 0) {
                $policyRows = @((Get-CAInvNarrowedFinding -Policies $access.Narrowed -Allow DeviceFilter, ClientApps -Singular 'blocks access or requires a managed device' -Plural 'block access or require a managed device').Rows | ForEach-Object { [pscustomobject]@{ Policy = $_.Policy; State = $_.State; Counted = "No, narrowed by $($_.'Narrowed by')" } })
            }
            return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $rows -Fact $facts -Expected $expected -Evidence (Get-Raw $access.Narrowed @()) -Fix $fix
        }
        $users = @(Get-CAInvCoverageUser)
        $counted = @(@($access.Proven) + $slicePolicies)
        $coverage = if ($counted.Count -gt 0) { Get-CAInvUserCoverage -Policies $access.Proven -Users $users -Narrowed $access.Narrowed -Allow DeviceFilter, ClientApps -Slices $slices }
        if ($toJudge.Count -gt 0 -and (-not $coverage -or $coverage.Verdict -ne 'Passed')) {
            $counted = @(@($access.Proven) + $slicePolicies + $toJudge)
            $coverage = Get-CAInvUserCoverage -Policies @(@($access.Proven) + @($access.Unclear)) -Users $users -Narrowed $access.Narrowed -Allow DeviceFilter, ClientApps -Slices $allSlices
            if ($coverage.Verdict -eq 'Passed') {
                $judge = @($toJudge | ForEach-Object {
                    $row = Get-CAInvPolicyRow -Policy $_
                    $reach = Get-CAInvUnmanagedDeviceReach -Policy $_
                    [pscustomobject]@{
                        Policy = $row.Policy; State = $row.State
                        Judge = @(
                            if ($reach.Reach -ne 'All') { "whether the device filter keeps every unmanaged device in scope ($($reach.Mode): $($reach.Rule))" }
                            $policy = $_
                            if (@($services | Where-Object { Test-CAInvPolicyMayIncludeApplication -Policy $policy -Application $_ }).Count -gt 0) { 'whether the application filter keeps Exchange, SharePoint and Teams in the policy' }
                        ) -join '; '
                    }
                })
                $judgeFix = Format-CAInvFix -Goal 'set the idle session timeout, so no filter needs a judgement.' -Steps @(
                    "Open $(Format-CAInvFixName @($toJudge | ForEach-Object displayName)) and check what the column Judge names. It is fine when no unmanaged device and none of these web apps is left out."
                    'This check cannot record that judgement. To pass, go to the [Microsoft 365 admin center](https://admin.microsoft.com) > **Settings** > **Org settings** > **Security & privacy** > **Idle session timeout**.'
                    'Turn it on with 3 hours or less.'
                ) -WatchOut 'The timeout applies to the whole organization.' -Link ([ordered]@{ 'Idle session timeout for Microsoft 365' = 'https://learn.microsoft.com/en-us/microsoft-365/admin/manage/idle-session-timeout-web-apps' })
                return Complete-CAInvTest -Investigate -Summary "$finding Whether every user needs a managed device depends on a filter that a person must judge." -PolicyTable $judge -Table $rows -Fact $facts -Expected $expected -AffectedObjects $toJudge -AffectedObjectType ConditionalAccess -Evidence (Get-Raw $toJudge @($coverage.Evidence)) -Fix $judgeFix
            }
        }
        $policyRows = @($counted | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($_ -in $toJudge) { 'To judge, the filter' } else { 'Yes' }) } })
        $raw = Get-Raw @(@($counted) + @($access.Narrowed)) @($coverage.Evidence)
        if ($coverage.CustomRolePolicies.Count -gt 0) { $facts['Custom role'] = "$(@($coverage.CustomRolePolicies | ForEach-Object { "'$_'" }) -join ', ') uses a custom role that an uncovered user holds. Conditional Access ignores custom roles." }
        if ($coverage.Verdict -eq 'Failed') {
            return Complete-CAInvTest -Passed $false -Summary "$finding Not every user needs a managed device. $($coverage.Count)" -PolicyTable $policyRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -Expected $expected -AffectedObjects $counted -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        if ($coverage.Verdict -ne 'Passed') {
            if ($coverage.Total -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary 'There is no user to judge, so the timeout exposes no user.' -PolicyTable $policyRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
            }
            $summary = "Not measured: for $(Format-CAInvCount ($coverage.Unknown.Count + $coverage.Uncovered.Count) 'user') the table says what is missing. $($coverage.Count)"
            return Complete-CAInvTest -Investigate -Undecided -Summary $summary -PolicyTable $policyRows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -Evidence $raw -Fix (Get-CAInvCoverageSkipFix -Coverage $coverage -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory')
        }
        $excluded = Get-CAInvExcludedApplicationNote -Policies $counted
        if ($excluded) { $facts['Excluded applications'] = $excluded.Trim() }
        Complete-CAInvTest -Passed $true -Summary "$finding Every user needs a managed device$(if (@($counted | Where-Object { -not (Test-CAInvPolicyModernClients $_) }).Count -gt 0) { ' in the browser' }) for $(if ($excluded) { 'Exchange, SharePoint and Teams, so nobody has a session there' } else { 'all resources, so nobody has a session' }) on an unmanaged device." -PolicyTable $policyRows -Table $(if ($coverage.ShortRows.Count -gt 0) { $coverage.ShortRows } else { $rows }) -MaxRows 60 -Fact $facts -AffectedObjects $counted -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The idle session timeout could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
