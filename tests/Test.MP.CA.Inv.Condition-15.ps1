function Test-MpCAInvCondition15 {
    [MaesterTest(Id='MP.CA.Inv.Condition-15',Title='Sessions limited on unmanaged devices',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre=('T1539','T1550.004'),Control='cis-m365:5.2.2.13',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-persistent-browser',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')

        function Test-BrowserClient($Policy) {
            $types = @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
            $types.Count -eq 0 -or $types -contains 'all' -or $types -contains 'browser'
        }
        function Join-Missing($List, $Items) { foreach ($item in $Items) { if ($item -and $item -notin $List) { $List.Add($item) } } }
        function Get-Names($Items) { @($Items | ForEach-Object { "'$($_.displayName)'" }) -join ', ' }
        # What a person has to judge in these policies: a device filter, or an interval that Microsoft added later. In a policy that
        # lets only managed devices in, the interval does not matter.
        function Test-JudgeInterval($Policy, $Control) {
            $Control.Name -eq 'Sign-in frequency' -and $Policy -in $Control.Listed.Policy -and
                -not (Test-CAInvSignInFrequencyKnown -Policy $Policy) -and -not (Test-CAInvPolicyKeepsUnmanagedOut $Policy)
        }
        function Get-JudgeSubject($Items, $Control) {
            $interval = @($Items | Where-Object { Test-JudgeInterval $_ $Control })
            $filter = @($Items | Where-Object { $_ -notin $interval -or (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'All' })
            @(
                if ($filter.Count -gt 0) { "the device filter of $(Get-Names $filter)" }
                if ($interval.Count -gt 0) { "the interval of the sign-in frequency of $(Get-Names $interval)" }
            ) -join ' and on '
        }

        # A managed device in only the browser leaves no browser session on an unmanaged device, but it leaves the apps open.
        # A session policy that excludes Exchange Online, SharePoint Online, Teams or the Office 365 app group does not count,
        # the same as Condition-16 treats an excluded app. Other excluded apps keep the note of the Passed result.
        $serviceExclusions = @('00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe', 'Office365')
        $sessionPolicies = @($policies | Where-Object { -not (@(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @()) | Where-Object { $_ -in $serviceExclusions }) })
        $keepers = @{ signInFrequency = Get-CAInvUnmanagedAccessPolicy -Policies $sessionPolicies; persistentBrowser = Get-CAInvUnmanagedAccessPolicy -Policies $sessionPolicies -Browser }
        $keptOutOff = @($policies | Where-Object {
            -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and (Test-CAInvPolicyModernClients $_) -and
            @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -eq 0 -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All') -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None'
        })

        # A policy for browsers and one for apps count together. One for only legacy clients never counts.
        function Test-ModernAny($Policy) {
            $types = @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
            $types.Count -eq 0 -or @($types | Where-Object { $_ -in 'all', 'browser', 'mobileAppsAndDesktopClients' }).Count -gt 0
        }
        $definitions = @(
            @{ Name = 'Sign-in frequency'; Need = 'a sign-in frequency of 7 days or less'; Path = 'signInFrequency'; Allow = @('DeviceFilter'); Part = @('Platforms', 'ClientApps') }
            @{ Name = 'Browser session'; Need = 'a browser session that is never persistent'; Path = 'persistentBrowser'; Allow = @('DeviceFilter', 'ClientApps'); Part = @('Platforms') }
        )
        $controls = foreach ($definition in $definitions) {
            $access = $keepers[$definition.Path]
            $own = [ordered]@{ Proven = @(); Unclear = @(); Narrowed = @(); Off = @(); UnclearPlatform = @() }
            $listed = [System.Collections.Generic.List[object]]::new()
            foreach ($policy in @($policies | Where-Object { Get-CAInvProperty $_ "sessionControls.$($definition.Path).isEnabled" $false } | Sort-Object displayName)) {
                $reach = (Get-CAInvUnmanagedDeviceReach -Policy $policy).Reach
                # Graph does not say how long an interval is that Microsoft adds later. A policy that is on for every sign-in is then
                # for a person to judge, also when it is one of the policies per device platform.
                $open = $definition.Path -eq 'signInFrequency' -and -not (Test-CAInvSignInFrequencyKnown -Policy $policy)
                $onAll = $open -and (Test-CAInvPolicyEnabled $policy) -and @(Get-CAInvPolicyNarrowing -Policy $policy -Allow $definition.Allow).Count -eq 0
                $onPlatform = $open -and -not $onAll -and (Test-CAInvPolicyEnabled $policy) -and (Test-ModernAny $policy) -and @(Get-CAInvPolicyNarrowing -Policy $policy -Allow @($definition.Allow + $definition.Part)).Count -eq 0
                $reason = if (@(@(Get-CAInvProperty $policy 'conditions.applications.excludeApplications' @()) | Where-Object { $_ -in $serviceExclusions }).Count -gt 0) { 'No, excludes Exchange Online, SharePoint Online, Teams or the Office 365 app group' }
                elseif (Test-CAInvPolicyBlocks $policy) { 'No, the policy blocks' }
                elseif (-not (Test-CAInvPolicyIncludesApplication -Policy $policy -Application 'All')) { 'No, not all resources' }
                elseif ($reach -eq 'None') { 'No, the device filter does not apply to unregistered devices' }
                elseif ($onAll -and $reach -ne 'All' -and (Test-CAInvPolicyKeepsUnmanagedOut $policy)) { 'To judge, the device filter' }
                elseif ($onAll) { 'To judge, the interval is not known' }
                elseif ($open) { 'No, the interval is not known' }
                elseif ($definition.Path -eq 'signInFrequency' -and ($null -eq (Get-CAInvSignInFrequencyHour -Policy $policy) -or (Get-CAInvSignInFrequencyHour -Policy $policy) -gt 168)) { 'No, not 7 days or less' }
                elseif ($definition.Path -eq 'persistentBrowser' -and [string](Get-CAInvProperty $policy 'sessionControls.persistentBrowser.mode' '') -ne 'never') { 'No, not never persistent' }
                elseif ($definition.Path -eq 'persistentBrowser' -and -not (Test-BrowserClient $policy)) { 'No, not for the browser' }
                elseif (-not (Test-CAInvPolicyEnabled $policy)) { 'No, report-only or off' }
                elseif (@(Get-CAInvPolicyNarrowing -Policy $policy -Allow $definition.Allow).Count -gt 0) { "No, narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $policy -Allow $definition.Allow | ForEach-Object Label) -join ', ')" }
                elseif ($reach -ne 'All') { 'To judge, the device filter' }
                else { 'Yes' }
                if ($reason -eq 'Yes') { $own.Proven += $policy }
                elseif ($reason -like 'To judge, *') { $own.Unclear += $policy }
                elseif ($reason -eq 'No, the interval is not known' -and $onPlatform) { $own.UnclearPlatform += $policy }
                elseif ($reason -like 'No, narrowed by *') { $own.Narrowed += $policy }
                elseif ($reason -eq 'No, report-only or off') { $own.Off += $policy }
                $listed.Add([pscustomobject]@{ Policy = $policy; Reason = $reason })
            }
            # A user who only gets in from a managed device has no session on an unmanaged one.
            $proven = [System.Collections.Generic.List[object]]::new()
            Join-Missing $proven (@($own.Proven) + @($access.Proven))
            $unclear = [System.Collections.Generic.List[object]]::new()
            # A policy that keeps unmanaged devices out proves the limit, whatever its own interval is.
            Join-Missing $unclear (@($own.Unclear | Where-Object { $_ -notin $proven }) + @($access.Unclear))
            $narrowed = [System.Collections.Generic.List[object]]::new()
            Join-Missing $narrowed (@($own.Narrowed) + @($access.Narrowed))
            # Policies per device platform or client app count together when none is left out.
            $byPlatform = @($own.Narrowed | Where-Object { (Test-ModernAny $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow @($definition.Allow + $definition.Part)).Count -eq 0 })
            $platformProven = [System.Collections.Generic.List[object]]::new()
            Join-Missing $platformProven (@($byPlatform | Where-Object { (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -eq 'All' }) + @($access.ProvenPlatform))
            # A managed device for only the browser fills the part of the browser.
            if ('ClientApps' -in $definition.Part) { Join-Missing $platformProven @(@($keepers.persistentBrowser.Proven) + @($keepers.persistentBrowser.ProvenPlatform) | Where-Object { $_ -notin $proven }) }
            $perClient = 'ClientApps' -in $definition.Part
            $platformUnclear = [System.Collections.Generic.List[object]]::new()
            Join-Missing $platformUnclear (@($byPlatform | Where-Object { $_ -notin $platformProven }) + @(@($own.UnclearPlatform) + @($access.UnclearPlatform) | Where-Object { $_ -notin $platformProven }))
            $slices = @(Get-CAInvPolicySlice -Policies @($platformProven) -Platform -ClientApp:$perClient)
            $allSlices = @(Get-CAInvPolicySlice -Policies @(@($platformProven) + @($platformUnclear)) -Platform -ClientApp:$perClient)
            [pscustomobject]@{
                Slices = $slices; AllSlices = $allSlices
                Together = @(if ($slices.Count -gt 0) { $platformProven })
                Waiting = @(if ($slices.Count -eq 0 -and $allSlices.Count -gt 0) { $platformProven })
                Judge = @(@($unclear) + @(if ($allSlices.Count -gt 0) { $platformUnclear }))
                Name = $definition.Name; Need = $definition.Need; Allow = $definition.Allow; Listed = $listed
                Proven = @($proven); Unclear = @($unclear); Narrowed = @($narrowed); Own = $own
                Verdict = ''; Text = ''; Coverage = $null; ProvenCovered = ''
            }
        }

        $users = $null
        $usersError = ''
        foreach ($control in $controls) {
            $notCounted = @($control.Listed | Where-Object { $_.Reason -ne 'Yes' -and $_.Reason -notlike 'To judge, *' -and $_.Policy -notin @(@($control.Proven) + $control.Together + $control.Judge) })
            function Get-NotCountedText($Items) {
                $items = @($Items | Where-Object { $_ })
                if ($items.Count -eq 0) { return '' }
                " Not counted: $(@($items | Group-Object Reason | Sort-Object Count -Descending | ForEach-Object { "$(Format-CAInvCount $_.Count 'policy' 'policies') ($($_.Name -replace '^No, ', ''))" }) -join ', ')."
            }
            if ($control.Proven.Count -eq 0 -and $control.Unclear.Count -eq 0 -and $control.AllSlices.Count -eq 0) {
                $control.Verdict = 'Failed'
                $narrowedText = if ($control.Narrowed.Count -gt 0) { " $((Get-CAInvNarrowedFinding -Policies $control.Narrowed -Allow $control.Allow -Singular 'would count' -Plural 'would count').Summary)" } else { '' }
                $control.Text = "$($control.Name): no policy that is on gives $($control.Need) for all resources on unmanaged devices.$narrowedText$(Get-NotCountedText $notCounted)"
                # No policy counts, so there is no user coverage.
                continue
            }
            try {
                if ($usersError) { $control.Verdict = 'Skipped'; $control.Text = "$($control.Name): $usersError"; continue }
                if ($null -eq $users) {
                    try { $users = @(Get-CAInvCoverageUser) }
                    catch {
                        if (-not (Test-CAInvReadError $_)) { throw }
                        $usersError = [string]$_.Exception.Message
                        throw
                    }
                }
                $first = Get-CAInvUserCoverage -Policies $control.Proven -Users $users -Narrowed $control.Narrowed -Allow $control.Allow -GuestTypeColumn -Slices $control.Slices
                $control.ProvenCovered = "$($first.Covered) of $($first.Total)"
                # With only emergency accounts everyone may be left out, but without a policy that counts nothing proves the limit.
                if (($first.Verdict -eq 'Passed' -and $control.Proven.Count + $control.Slices.Count -gt 0) -or $control.Judge.Count -eq 0) {
                    $control.Verdict = $first.Verdict
                    $control.Coverage = $first
                    # Everyone is covered without them.
                    $control.Judge = @()
                    $control.Waiting = @()
                }
                else {
                    $second = Get-CAInvUserCoverage -Policies @($control.Proven + $control.Unclear) -Users $users -Narrowed $control.Narrowed -Allow $control.Allow -GuestTypeColumn -Slices $control.AllSlices
                    $control.Verdict = if ($second.Verdict -eq 'Passed') { 'Investigate' } else { $second.Verdict }
                    if ($second.Verdict -eq 'Passed') {
                        # Which of them decide, and which policies for the other platforms count only together with those.
                        $needed = @(Get-CAInvDecidingPolicy -Policies @($control.Proven + $control.Unclear) -Judge @($control.Waiting + $control.Judge) -Users $users -Slices $control.AllSlices)
                        # None is needed when only emergency accounts are left. Then all of them stay, because no policy proves the limit.
                        if ($needed.Count -gt 0) {
                            $control.Judge = @($control.Judge | Where-Object { $_ -in $needed })
                            $control.Waiting = @($control.Waiting | Where-Object { $_ -in $needed })
                        }
                    }
                    $control.Coverage = if ($second.Verdict -eq 'Passed') { $first } else { $second }
                }
                # Counted with the policies a person must judge: say that this coverage is not proven.
                $judgeText = if ($control.Verdict -eq 'Failed' -and $control.Coverage -ne $first -and $first.Covered -lt $control.Coverage.Covered) {
                    $reached = @($users | Where-Object { $control.Coverage.FirstCover.ContainsKey([string]$_.id) -and -not $first.FirstCover.ContainsKey([string]$_.id) })
                    $deciding = (Get-CAInvUserOverlap -First $control.Judge -Second $control.Judge -Users $reached).FirstPolicies
                    " The coverage depends on $(Get-JudgeSubject @($control.Judge | Where-Object { $_ -in $deciding }) $control), which a person must judge; without it $($control.ProvenCovered) are proven covered."
                } else { '' }
                $control.Text = switch ($control.Verdict) {
                    'Failed' { "$($control.Name): $($control.Coverage.Count)$judgeText$(Get-NotCountedText @($notCounted | Where-Object Reason -NotLike 'No, narrowed by *'))" }
                    'Skipped' { "$($control.Name): coverage could not be fully measured. $($control.Coverage.Count)" }
                    'Investigate' { "$($control.Name): $($control.ProvenCovered) are proven covered. The others depend on $(Get-JudgeSubject $control.Judge $control), which a person must judge." }
                    default { '' }
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $control.Verdict = 'Skipped'
                $control.Text = "$($control.Name): $($_.Exception.Message)"
            }
        }

        # Microsoft Learn does not say which one wins when another policy makes the browser session always persistent.
        $persistent = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and (Test-BrowserClient $_) -and -not (Test-CAInvPolicyNoTarget $_) -and
            (Get-CAInvProperty $_ 'sessionControls.persistentBrowser.isEnabled' $false) -and
            (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None' -and
            # Who is blocked, or only gets in from a managed device, has no session on an unmanaged one.
            -not (Test-CAInvPolicyKeepsUnmanagedOut $_)
        })
        $always = @($persistent | Where-Object { [string](Get-CAInvProperty $_ 'sessionControls.persistentBrowser.mode' '') -eq 'always' })
        $browser = $controls[1]
        if ($always.Count -gt 0 -and $browser.Verdict -in 'Passed', 'Investigate' -and $users) {
            # It matters only where such a policy meets one that says never, for a user who gets in from an unmanaged device.
            # An emergency account may be left out, so it does not count. When these are not known, everyone counts.
            $emergency = @()
            try { $emergency = @((Get-CAInvUserCoverage -Policies @() -Users $users).Allowed | ForEach-Object Id) }
            catch { if (-not (Test-CAInvReadError $_)) { throw } }
            $never = @($persistent | Where-Object { [string](Get-CAInvProperty $_ 'sessionControls.persistentBrowser.mode' '') -eq 'never' })
            $always = @(Get-CAInvPolicyCollision -First $always -Second $never -Keeper @(@($keepers.persistentBrowser.Proven) + $keepers.persistentBrowser.ProvenPlatform) -Users @($users | Where-Object { [string]$_.id -notin $emergency }))
        }
        if ($always.Count -gt 0 -and $browser.Verdict -in 'Passed', 'Investigate') {
            $conflict = "$(Get-Names $always) $(if ($always.Count -eq 1) { 'makes' } else { 'make' }) the browser session always persistent, and Microsoft Learn does not say which policy wins."
            $browser.Text = if ($browser.Verdict -eq 'Investigate') { "$($browser.Text) $conflict" } else { "$($browser.Name): $conflict" }
            $browser.Verdict = 'Investigate'
        }
        else { $always = @() }

        $verdict = @('Failed', 'Skipped', 'Investigate', 'Passed' | Where-Object { $_ -in $controls.Verdict })[0]
        $counted = [System.Collections.Generic.List[object]]::new()
        foreach ($control in $controls) { Join-Missing $counted (@($control.Proven) + $control.Together + @($(if ($control.Verdict -eq 'Investigate') { $control.Judge }))) }
        # One fact per control that does not pass; the label is the control, so its name is cut from the text.
        $facts = [ordered]@{}
        foreach ($control in @($controls | Where-Object Verdict -ne 'Passed')) {
            if ($control.Verdict -eq 'Skipped') { $facts['Not measured'] = @(@($facts['Not measured']) + $control.Text | Where-Object { $_ }) -join ' ' }
            else { $facts[$control.Name] = $control.Text.Substring($control.Name.Length + 2) }
        }

        $longText = ''
        if ($verdict -in 'Passed', 'Failed') {
            $long = @(@($controls[0].Own.Proven) + @($controls[0].Own.Unclear) + @($controls[0].Together) | Where-Object { (Get-CAInvSignInFrequencyHour -Policy $_) -gt 1 })
            if ($long.Count -gt 0) { $longText = "The Microsoft template uses a sign-in frequency of 1 hour; $(Format-CAInvCount $long.Count 'counted policy' 'counted policies') $(if ($long.Count -eq 1) { 'allows' } else { 'allow' }) longer." }
        }
        $offText = if ($keptOutOff.Count -gt 0 -and $verdict -ne 'Passed') { "$(Format-CAInvCount $keptOutOff.Count 'policy' 'policies') would keep unmanaged devices out but $(if ($keptOutOff.Count -eq 1) { 'is' } else { 'are' }) report-only or off, so not counted." } else { '' }

        # Extra fact, after the verdict is known; it never changes it.
        $factText = ''
        $fact = Get-CAInvSignInFact -Query "SigninLogs | where TimeGenerated > ago({days}d) and ResultType == `"0`" | $(Get-CAInvUnmanagedSignInKql)"
        # Without any successful sign-in in scope the log says nothing.
        if ($fact.Read -and $fact.Rows.Count -gt 0 -and [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -gt 0) {
            $signIns = [long]$fact.Rows[0].SignIns
            $factText = if ($signIns -gt 0) { "In the last $($fact.Days) days there were $signIns successful interactive sign-ins by $([long]$fact.Rows[0].Users) users from a device that is not managed." }
            else { "The logs of the last $($fact.Days) days show no successful interactive sign-in from a device that is not managed." }
        }

        $expected = 'Every enabled user has a sign-in frequency of 7 days or less and a never persistent browser session on unmanaged devices, or can only get in from a managed device.'
        if ($longText) { $facts['Longer than the template'] = $longText }
        if ($offText) { $facts['Not switched on'] = $offText }
        if ($factText) { $facts['Unmanaged sign-ins'] = $factText }
        $slim = @($policies | Where-Object { $_ -in $counted -or (Get-CAInvProperty $_ 'sessionControls.signInFrequency.isEnabled' $false) -or (Get-CAInvProperty $_ 'sessionControls.persistentBrowser.isEnabled' $false) } |
            ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; state = $_.state; deviceFilter = Get-CAInvProperty $_ 'conditions.devices.deviceFilter' $null; sessionControls = Get-CAInvProperty $_ 'sessionControls' $null; grantControls = Get-CAInvProperty $_ 'grantControls' $null } })
        $affected = @(if ($counted.Count -gt 0) { $counted } else { $controls | ForEach-Object { $_.Listed } | ForEach-Object { $_.Policy } | Sort-Object id -Unique })

        function Get-CoverageRow($Items) {
            # The table takes its columns from the first row, so every row gets every column.
            $columns = @($Items | ForEach-Object { $_.Coverage.ShortRows } | Where-Object { $_ } | ForEach-Object { $_.PSObject.Properties.Name } | Select-Object -Unique)
            foreach ($control in $Items) {
                foreach ($row in @($control.Coverage.ShortRows)) {
                    if (-not $row) { continue }
                    $out = [ordered]@{ Control = $control.Name }
                    foreach ($column in $columns) { $out[$column] = Get-CAInvProperty $row $column '' }
                    [pscustomobject]$out
                }
            }
        }
        function Get-PolicyRow($Items) {
            foreach ($control in $Items) {
                foreach ($item in $control.Listed) {
                    $row = Get-CAInvPolicyRow -Policy $item.Policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = $(if ($item.Policy -in $control.Together) { 'Yes, together with the policies for the other platforms' } elseif ($control.Verdict -eq 'Investigate' -and $item.Policy -in $control.Waiting) { 'Yes, if the policies for the other platforms count' } elseif ($item.Policy -in $control.Proven -and $item.Reason -ne 'Yes') { 'Yes, only managed devices get in' } elseif ($control.Verdict -in 'Passed', 'Investigate' -and $item.Policy -notin $control.Judge -and $item.Reason -like 'To judge, *') { 'No, not needed for the result' } elseif ($control.Verdict -eq 'Investigate' -and $item.Policy -in $control.Judge -and $item.Reason -notlike 'To judge, *') { 'To judge, together with the policies for the other platforms' } else { $item.Reason }) }
                }
                foreach ($policy in @($control.Proven | Where-Object { $_ -notin $control.Listed.Policy })) {
                    $row = Get-CAInvPolicyRow -Policy $policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = 'Yes, only managed devices get in' }
                }
                foreach ($policy in @($control.Together | Where-Object { $_ -notin $control.Listed.Policy })) {
                    $row = Get-CAInvPolicyRow -Policy $policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = 'Yes, together with the policies for the other platforms' }
                }
                foreach ($policy in @(if ($control.Verdict -eq 'Investigate') { $control.Waiting | Where-Object { $_ -notin $control.Listed.Policy } })) {
                    $row = Get-CAInvPolicyRow -Policy $policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = 'Yes, if the policies for the other platforms count' }
                }
            }
        }

        $policyRows = @(Get-PolicyRow $controls)
        # Name the client apps when that is what the policies together cover.
        $clientParts = @($controls | ForEach-Object { @($_.Together) + @($_.Waiting) } | Where-Object { $_ -and -not (Test-CAInvPolicyModernClients $_) } | ForEach-Object { (Get-CAInvPolicyRow -Policy $_).Policy })
        foreach ($row in $policyRows) { if ($row.Policy -in $clientParts) { $row.Counted = $row.Counted -replace 'the other platforms', 'the other platforms and client apps' } }
        if ($policyRows.Count -eq 0) { $facts['Policies'] = 'None sets a sign-in frequency or persistent browser session, or keeps unmanaged devices out.' }
        $covered = @($controls | ForEach-Object { if ($_.Coverage) { $_.Coverage.Evidence } })
        $raw = @([pscustomobject]@{ policiesRead = $policies.Count; policies = $slim; users = @($covered | Group-Object Id | ForEach-Object { $_.Group[0] }) })
        if ($verdict -eq 'Passed') {
            $facts['Coverage'] = @($controls | ForEach-Object { "$($_.Name): $($_.Coverage.Count)" }) -join ' '
            $excluding = @($counted | Where-Object { (Get-CAInvPolicyTarget -Policy $_).LeavesOut })
            if ($excluding.Count -gt 0) { $facts['Excluded applications'] = "$(Format-CAInvCount $excluding.Count 'counted policy' 'counted policies') $(if ($excluding.Count -eq 1) { 'excludes' } else { 'exclude' }) applications, by name or with a filter. The limits do not hold there." }
            return Complete-CAInvTest -Passed $true -Summary 'Every enabled user has both session limits on unmanaged devices, or can only get in from a managed device.' -PolicyTable $policyRows -Table @(Get-CoverageRow $controls) -MaxRows 100 -Fact $facts -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
        }
        if ($verdict -eq 'Failed') {
            $failed = @($controls | Where-Object Verdict -eq 'Failed')
            return Complete-CAInvTest -Passed $false -Summary "Sessions on unmanaged devices are not limited for every user: missing is $(@($failed | ForEach-Object Need) -join ' and ')." -PolicyTable $policyRows -Table @(Get-CoverageRow $failed) -MaxRows 100 -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix (Get-CAInvSessionLimitFix -Control $failed -KeptOutOff $keptOutOff)
        }
        if ($verdict -eq 'Skipped') {
            $unread = @($controls | Where-Object Verdict -eq 'Skipped')
            $measured = @($unread | ForEach-Object { $_.Coverage } | Where-Object { $_ })
            $skipFix = if ($measured.Count -gt 0) { Get-CAInvCoverageSkipFix -Coverage $measured[0] -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory' }
                else { Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory' }
            return Complete-CAInvTest -Investigate -Undecided -Summary 'The session limits on unmanaged devices could not be fully measured.' -PolicyTable $policyRows -Table @(Get-CoverageRow $unread) -MaxRows 100 -Fact $facts -Evidence $raw -Fix $skipFix
        }
        $rows = @(foreach ($control in @($controls | Where-Object Verdict -eq 'Investigate')) {
            foreach ($policy in @($control.Judge) + @($always | Where-Object { $control.Name -eq $browser.Name -and $_ -notin $control.Judge })) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $reach = Get-CAInvUnmanagedDeviceReach -Policy $policy
                [pscustomobject]@{
                    Control = $control.Name; Policy = $row.Policy; State = $row.State
                    'Device filter' = if ($reach.Rule) { "$($reach.Mode): $($reach.Rule)" } else { 'None' }
                    'To judge' = if ($policy -in $always) { 'Always persistent: does it apply to users on unmanaged devices?' } elseif (Test-JudgeInterval $policy $control) { "The interval of the sign-in frequency$(if ($reach.Reach -ne 'All') { ', and the device filter' })" } elseif ($reach.Reach -eq 'Part') { 'Unregistered ones, not every registered one' } else { 'Cannot be told from the rule' }
                    'Proven covered' = $control.ProvenCovered
                }
            }
        })
        $filtered = @($controls | Where-Object Verdict -eq 'Investigate' | ForEach-Object { $_.Judge } | Where-Object { $_ -notin $always -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'All' })
        $intervals = @($controls | Where-Object Verdict -eq 'Investigate' | ForEach-Object { $control = $_; $control.Judge | Where-Object { Test-JudgeInterval $_ $control } })
        $fix = Format-CAInvFix -Goal 'make sure no session limit depends on a judgement.' -Steps @(
            if ($intervals.Count -gt 0) { "Open $(Format-CAInvFixName @($intervals | ForEach-Object displayName | Select-Object -Unique)) and look at **Session** > **Sign-in frequency**. 7 days or less: nothing is wrong, and the result stays Investigate until this check knows the interval. Longer: set **Periodic reauthentication** of 7 days or less." }
            if ($filtered.Count -gt 0) {
                "Open $(Format-CAInvFixName @($filtered | ForEach-Object displayName | Select-Object -Unique)) and check under **Conditions** > **Filter for devices** that every unmanaged device stays in scope."
                'It is fine when it does. The check cannot record that judgement, so to pass, set **Include filtered devices** with the rule `device.trustType -ne "ServerAD" -or device.isCompliant -ne True`.'
            }
            if ($always.Count -gt 0) {
                "Open $(Format-CAInvFixName @($always | ForEach-Object displayName)) and remove **Persistent browser session: Always persistent**, or make sure it cannot apply on an unmanaged device."
            }
            'Run the test again.'
        ) -Link ([ordered]@{ 'Require reauthentication and disable browser persistence' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-persistent-browser' })
        Complete-CAInvTest -Investigate -Summary 'Sessions on unmanaged devices need a judgement about the policies in the table.' -PolicyTable $policyRows -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether sessions on unmanaged devices are limited could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
