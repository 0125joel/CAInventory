function Test-MpCAInvDevice16 {
    [MaesterTest(Id='MP.CA.Inv.Device-16',Title='Administration only from chosen workstations',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='High',Mitre='T1078.004',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/security/zero-trust/adopt/implement-privileged-access-enforce',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All'
    # The two app groups: Microsoft Admin Portals by name, and the Windows Azure Service Management API by its app id, which is the same in every tenant (as MP.CA.Inv.Foundation-16).
    $groups = 'MicrosoftAdminPortals', '797f4846-ba00-4fd7-ba43-dac1f8f63013'
    $groupNames = @{ 'MicrosoftAdminPortals' = 'Microsoft Admin Portals'; '797f4846-ba00-4fd7-ba43-dac1f8f63013' = 'Windows Azure Service Management API' }
    $expected = 'Every enabled internal administrator is covered for Microsoft Admin Portals and for the Windows Azure Service Management API by a policy that is on and blocks every device that is not set aside for administration. That policy also stops an ordinary compliant device and a device that is not registered.'
    $link = [ordered]@{
        'Enforce privileged access' = 'https://learn.microsoft.com/security/zero-trust/adopt/implement-privileged-access-enforce'
        'Filter for devices'        = 'https://learn.microsoft.com/entra/identity/conditional-access/concept-condition-filters-for-devices'
    }
    # The workstations need the mark before the policy goes On: without it the policy locks administrators out.
    $first = 'Mark each workstation for administration first: set **extensionAttribute1** of the device to **SAW** in Microsoft Graph, and check that each has the mark. Without the mark the policy locks administrators out.'
    $watch = @('Keep a workstation with the mark at hand before the policy goes On. A new or reset workstation has no mark.')

    # The device filter is judged on a device that is not registered (no properties at all), an ordinary compliant company device,
    # joined to Microsoft Entra ID or hybrid joined, and every other kind of device without a mark. Only these properties are known; a rule on any other property gives Unknown.
    function Get-Device16Sample([string] $TrustType, [string] $System = 'Windows', [string] $Owner = 'Company', [string] $Compliant = 'True') {
        $device = [ordered]@{ trustType = $TrustType; isCompliant = $Compliant; deviceOwnership = $Owner; operatingSystem = $System; deviceId = '00000000-0000-0000-0000-000000000000' }
        for ($number = 1; $number -le 15; $number++) { $device["extensionAttribute$number"] = '' }
        $device
    }
    $devices = @($null, (Get-Device16Sample 'AzureAD'), (Get-Device16Sample 'ServerAD'))
    $devices += foreach ($system in 'Windows', 'macOS', 'Linux', 'iOS', 'iPadOS', 'iPhone', 'Android', 'AndroidForWork') {
        foreach ($trust in 'AzureAD', 'ServerAD', 'Workplace') {
            foreach ($owner in 'Company', 'Personal') { foreach ($compliant in 'True', 'False') { Get-Device16Sample $trust $system $owner $compliant } }
        }
    }

    # Sure: the policy applies to all these devices. No: it does not apply to one of them, so it lets that device in.
    # Judge: a rule of which a person must judge what it lets in (an unknown property or mode).
    function Get-Device16Judgment($Policy) {
        $deviceRule = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.rule' -Default '')
        $mode = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.mode' -Default '')
        # The old device state condition can leave out every compliant or hybrid joined device.
        foreach ($path in 'devices.excludeDevices', 'devices.excludeDeviceStates', 'deviceStates.excludeStates') {
            if (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $Policy -Path "conditions.$path" -Default $null)) { return [pscustomobject]@{ Verdict = 'No'; Reason = 'also lets in an ordinary compliant device' } }
        }
        if (-not $deviceRule) { return [pscustomobject]@{ Verdict = 'Sure'; Reason = '' } }
        # Per device: Yes when the policy applies to it, No when it does not, Unknown when the rule cannot say.
        $applies = @(foreach ($device in $devices) {
                $match = Test-CAInvDeviceFilterRule -Rule $deviceRule -Device $device
                if ($mode -notin 'include', 'exclude' -or $match -eq 'Unknown') { 'Unknown' }
                elseif (($match -eq 'True') -eq ($mode -eq 'include')) { 'Yes' }
                else { 'No' }
            })
        $reasons = @(
            if ($applies[0] -eq 'No') { 'does not stop a device that is not registered' }
            if ($applies[1] -eq 'No' -or $applies[2] -eq 'No') { 'also lets in an ordinary compliant device' }
            elseif (@($applies | Select-Object -Skip 3) -contains 'No') { 'also lets in other devices without the mark' }
        )
        if ($reasons.Count -gt 0) { return [pscustomobject]@{ Verdict = 'No'; Reason = ($reasons -join '; ') } }
        if (@($applies | Where-Object { $_ -ne 'Yes' }).Count -eq 0) { return [pscustomobject]@{ Verdict = 'Sure'; Reason = '' } }
        [pscustomobject]@{ Verdict = 'Judge'; Reason = '' }
    }
    function Get-Device16Filter($Policy) {
        $deviceRule = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.rule' -Default '')
        $mode = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.mode' -Default '')
        if (-not $deviceRule) { return 'None' }
        if ($mode -eq 'exclude') { return "Exclude: $deviceRule" }
        if ($mode -eq 'include') { return "Include: $deviceRule" }
        "Unknown mode: $deviceRule"
    }
    function Test-Device16Filter($Policy) {
        [bool](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.rule' -Default '')
    }
    # A policy that applies to browsers or to apps, as Foundation-17 judges it.
    function Test-Device16Modern($Policy) {
        $types = @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
        $types.Count -eq 0 -or @($types | Where-Object { $_ -in 'all', 'browser', 'mobileAppsAndDesktopClients' }).Count -gt 0
    }
    function Test-Device16Reaches($Policy) {
        foreach ($group in $groups) { if (Test-CAInvPolicyReachesGroup -Policy $Policy -Group $group -OrFilter) { return $true } }
        $false
    }
    # Every known app of both groups, in this one policy and without an application filter that decides about it.
    function Test-Device16Holds($Policy) {
        foreach ($group in $groups) {
            $one = Get-CAInvApplicationGroupReach -Policies @($Policy) -Group $group
            if ($one.Open.Count -gt 0 -or $one.Unsure.Count -gt 0 -or $one.Whole.Count -eq 0) { return $false }
        }
        $true
    }
    function Get-Device16Row($Policy) {
        $row = Get-CAInvPolicyRow -Policy $Policy
        $narrowed = @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow ClientApps, DeviceFilter)
        if (-not (Test-CAInvPolicyEnabled -Policy $Policy)) {
            $counted = if ($row.State -eq 'Report-only') { 'No, report-only' } else { 'No, off' }
        }
        elseif (-not (Test-Device16Modern -Policy $Policy)) { $counted = 'No, only for legacy clients' }
        elseif ($narrowed.Count -gt 0) { $counted = "No, narrowed by $(@($narrowed | ForEach-Object Label) -join ', ')" }
        else {
            $judgment = Get-Device16Judgment -Policy $Policy
            if ($judgment.Verdict -eq 'No') { $counted = "No, $($judgment.Reason)" }
            elseif ($judgment.Verdict -eq 'Judge') { $counted = 'Depends on the rule' }
            elseif (Test-CAInvPolicyModernClients -Policy $Policy) { $counted = 'Yes' }
            else { $counted = 'Yes, for part of the client apps' }
        }
        [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Filter = (Get-Device16Filter -Policy $Policy); Counted = $counted }
    }
    # The apps of both groups per client app (browser, and mobile apps and desktop clients). An app that no policy holds is open.
    # Each part of the groups gives slices, and a user needs every slice of both groups.
    function Get-Device16Reach($Set, [switch] $Sure) {
        $clients = if (@($Set).Count -gt 0) { ConvertTo-CAInvClientAppMap -Policies $Set } else { @{ browser = @(); apps = @() } }
        $slices = [System.Collections.Generic.List[object]]::new()
        $open = [System.Collections.Generic.List[string]]::new()
        $unsure = [System.Collections.Generic.List[object]]::new()
        foreach ($group in $groups) {
            foreach ($client in 'browser', 'apps') {
                $part = Get-CAInvApplicationGroupReach -Policies @($clients[$client]) -Group $group -Sure:$Sure
                foreach ($policy in @($part.Unsure)) { if (@($unsure | ForEach-Object { [string]$_.id }) -notcontains [string]$policy.id) { $unsure.Add($policy) } }
                if ($part.Open.Count -gt 0) { foreach ($app in $part.Open) { $open.Add("$app ($client)") }; continue }
                if ($part.Slices.Count -eq 0) { $slices.Add([pscustomobject]@{ Platform = "$($groupNames[$group]), $client"; Policies = @($part.Whole); Doubt = '' }) }
                else { foreach ($slice in $part.Slices) { $slices.Add([pscustomobject]@{ Platform = "$($groupNames[$group]), $client, $($slice.Platform)"; Policies = @($slice.Policies); Doubt = $slice.Doubt }) } }
            }
        }
        [pscustomobject]@{ Slices = $slices.ToArray(); Open = @($open | Select-Object -Unique); Unsure = $unsure.ToArray() }
    }
    # Null when a group is open: a user cannot be covered for an app that no policy holds.
    function Get-Device16Coverage($Reach, $Users, $Roles) {
        if ($Reach.Open.Count -gt 0) { return $null }
        Get-CAInvUserCoverage -Policies @() -Slices $Reach.Slices -Users $Users -Roles $Roles
    }

    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $roleNames = @((Read-CAInvConfig -Name 'admin-roles').phishingResistantRoleTemplateIds.ids.PSObject.Properties.Name)
        # Blocks for the admin portals or the Azure management API. A policy with a limit that is not the point of the check does not count.
        $blocks = @($policies | Where-Object { (Test-CAInvPolicyBlocks -Policy $_) -and (Test-Device16Reaches -Policy $_) })
        $candidates = @($blocks | Where-Object { (Test-Device16Modern -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps, DeviceFilter).Count -eq 0 })
        $sure = [System.Collections.Generic.List[object]]::new()
        $judge = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in @($candidates | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })) {
            $judgment = Get-Device16Judgment -Policy $policy
            if ($judgment.Verdict -eq 'Sure') { $sure.Add($policy) }
            elseif ($judgment.Verdict -eq 'Judge') { $judge.Add($policy) }
        }
        $sure = @($sure)
        $judge = @($judge)
        $onPolicies = @($sure) + @($judge)
        $shown = @($blocks | Where-Object { (Test-Device16Filter -Policy $_) -or (Test-CAInvPolicyEnabled -Policy $_) } | Sort-Object { [string]$_.displayName })
        $rows = @($shown | ForEach-Object { Get-Device16Row -Policy $_ })
        $evidence = @([pscustomobject]@{ policiesRead = $policies.Count; policies = @(Get-CAInvPolicyEvidence $shown) })
        $facts = [ordered]@{}
        if ($shown.Count -eq 0) { $facts['Policies'] = 'None blocks the Microsoft Admin Portals or the Windows Azure Service Management API.' }

        # A policy that is off or report-only is named to switch on only when it is a block with a device filter, is judged Sure and holds every app of both groups.
        # A block without a filter is never named: it would lock every administrator out.
        $ready = @($policies | Where-Object {
                (Test-CAInvPolicyBlocks -Policy $_) -and (Test-Device16Reaches -Policy $_) -and (Test-Device16Modern -Policy $_) -and
                (Test-Device16Filter -Policy $_) -and -not (Test-CAInvPolicyEnabled -Policy $_) -and
                (Get-Device16Judgment -Policy $_).Verdict -eq 'Sure' -and (Test-CAInvPolicyModernClients -Policy $_) -and
                @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -eq 0 -and (Test-Device16Holds -Policy $_)
            })
        # And only when it covers every administrator. Without the users that is not known, so no policy is named.
        if ($ready.Count -gt 0) {
            try {
                $holders = Get-CAInvAdministrator
                $inside = @($holders.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -notin 'b2bCollaborationGuest', 'b2bCollaborationMember' })
                $ready = @($ready | Where-Object { $holders.Unread.Count -eq 0 -and (Get-Device16Coverage -Reach (Get-Device16Reach -Set @($_)) -Users $inside -Roles $holders.Roles).Verdict -eq 'Passed' } | ForEach-Object { [string]$_.displayName })
            }
            catch { $ready = @() }
        }
        $settings = [ordered]@{
            'Users'            = "**Directory roles**: $($roleNames -join ', '), and every other role that Microsoft marks as **Privileged**. A custom role cannot be chosen: put its holders in a group and add that group. Exclude your **emergency accounts**"
            'Target resources' = '**Microsoft Admin Portals** and **Windows Azure Service Management API**'
            'Conditions'       = '**Filter for devices**: Exclude, `device.extensionAttribute1 -eq "SAW"`'
            'Grant'            = '**Block access**'
        }
        $fix = Get-CAInvPolicyFix -Goal 'create a policy that blocks administration of the Microsoft Admin Portals and the Windows Azure Service Management API from every device that is not set aside for it.' -Settings $settings -Ready $ready -First $first -WatchOut $watch -Link $link

        if ($onPolicies.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on limits administration to chosen workstations.' -PolicyTable $rows -Fact $facts -Expected $expected -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }

        # First with the policies that are Sure. Judge is added only when the Sure policies leave an app open or do not cover every admin.
        $reachSure = Get-Device16Reach -Set $sure
        $reachBoth = if ($judge.Count -gt 0) { Get-Device16Reach -Set $onPolicies } else { $reachSure }
        if ($reachBoth.Open.Count -gt 0) {
            # Proven without any user: an app that no policy that is on holds stays Failed, whatever the users are.
            $facts['Open'] = $reachBoth.Open -join '; '
            return Complete-CAInvTest -Passed $false -Summary 'Not every app of the admin portals and the management API is blocked by a policy that is on.' -PolicyTable $rows -Fact $facts -Expected $expected -AffectedObjects $onPolicies -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }

        $administrators = Get-CAInvAdministrator
        $externalTypes = 'b2bCollaborationGuest', 'b2bCollaborationMember'
        $external = @($administrators.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -in $externalTypes })
        $users = @($administrators.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -notin $externalTypes })
        if ($external.Count -gt 0) { $facts['External users'] = "$(Format-CAInvCount $external.Count 'external user') with such a role $(if ($external.Count -eq 1) { 'is' } else { 'are' }) not judged here (see MP.CA.Inv.Identity-25 and MP.CA.Inv.Identity-20)." }
        $unreadText = if ($administrators.Unread.Count -gt 0) { "Part of the role information could not be read, so it is not known whether every administrator is covered: $($administrators.Unread -join ', ')." } else { '' }
        if ($unreadText) { $facts['Not read'] = $unreadText }

        $sureCoverage = Get-Device16Coverage -Reach $reachSure -Users $users -Roles $administrators.Roles
        $bothCoverage = if ($judge.Count -gt 0) { Get-Device16Coverage -Reach $reachBoth -Users $users -Roles $administrators.Roles } else { $sureCoverage }
        $sureOk = $null -ne $sureCoverage -and $sureCoverage.Verdict -eq 'Passed'
        $bothOk = $null -ne $bothCoverage -and $bothCoverage.Verdict -eq 'Passed'
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $onPolicies); users = @($bothCoverage.Evidence); unreadRoles = @($administrators.Unread) })

        # Covered only when a person judges a device filter: a review, not a proof.
        if (-not $sureOk -and $judge.Count -gt 0 -and $bothOk) {
            $names = @($judge | ForEach-Object { [string]$_.displayName })
            $judgeFix = Format-CAInvFix -Goal "check the device filter of $(Format-CAInvFixName $names)." -Steps @(
                'Does the rule in the table let through only the workstations that are set aside for administration? Then there is nothing to fix.'
                'Does it also let in another device? Leave the policy as it is. Mark the workstations: set **extensionAttribute1** to **SAW** in Microsoft Graph.'
                'Create a second block for the same administrators and portals, with **Filter for devices**: Exclude, `device.extensionAttribute1 -eq "SAW"`. Leave out your emergency accounts.'
                'Leave it in **Report-only** and use **Policy impact**. Keep a workstation with the mark at hand, and set the policy to **On**.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary 'The administrators are covered only when a person judges the device filter of a policy that is on.' -Table $bothCoverage.ShortRows -PolicyTable $rows -Fact $facts -Expected $expected -AffectedObjects $onPolicies -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $judgeFix
        }

        $coverage = if ($judge.Count -gt 0) { $bothCoverage } else { $sureCoverage }
        if ($coverage.Verdict -ne 'Passed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $administrators.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            if ($roles.Count -gt 0) { $facts['Roles with uncovered holders'] = $roles -join ', ' }
            if ($coverage.Verdict -eq 'Skipped' -and $coverage.Total -eq 0 -and $unreadText) {
                return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: the active holders of $(Format-CAInvCount $administrators.Unread.Count 'admin role') could not be read." -PolicyTable $rows -Fact $facts -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
            }
            if ($coverage.Total -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary 'Nobody actively holds one of these administrator roles, so there is nobody to judge.' -PolicyTable $rows -Table $coverage.ShortRows -Fact $facts -AffectedObjects $onPolicies -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
            }
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every administrator is limited to chosen workstations for administration.' -Expected $expected -AffectedObjects $onPolicies -PolicyTable $rows -Fact $facts -Link $link -Fix $fix
        }
        if ($administrators.Unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "Every administrator that could be read is covered, but $(Format-CAInvCount $administrators.Unread.Count 'admin role') could not be read." -PolicyTable $rows -Table $coverage.ShortRows -Fact $facts -AffectedObjects $onPolicies -AffectedObjectType ConditionalAccess -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
        }
        # Passed may not rest on a policy that only an application filter keeps on these apps.
        $filtered = @($reachSure.Unsure)
        if ($filtered.Count -gt 0) {
            $strict = Get-Device16Reach -Set $sure -Sure
            $strictCoverage = Get-Device16Coverage -Reach $strict -Users $users -Roles $administrators.Roles
            if ($strict.Open.Count -gt 0 -or $null -eq $strictCoverage -or $strictCoverage.Verdict -ne 'Passed') {
                return Complete-CAInvAppFilterReview -Policy $filtered -Lead 'Every administrator is limited to chosen workstations' -Resource 'the Microsoft Admin Portals and the Windows Azure Service Management API' -PolicyTable $rows -Table $coverage.ShortRows -Expected $expected -Evidence $raw -Link $link
            }
        }
        $left = if ($coverage.Allowed.Count -gt 0) { "; $($coverage.Allowed.Count) $(if ($coverage.Allowed.Count -eq 1) { 'is' } else { 'are' }) left out as allowed" } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Every administrator can manage the admin portals and the management API only from a chosen workstation, or is blocked$left." -PolicyTable $rows -Table $coverage.ShortRows -Fact $facts -AffectedObjects $onPolicies -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch {
        Complete-CAInvTest -Investigate -Summary "Administration from chosen workstations could not be checked: $($_.Exception.Message)" -Expected $expected -Fix (Get-CAInvReadFix -Permission $permission)
    }
}
