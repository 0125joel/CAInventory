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
        function Add-Missing($List, $Items) { foreach ($item in $Items) { if ($item -and $item -notin $List) { $List.Add($item) } } }
        function Get-Names($Items) { @($Items | ForEach-Object { "'$($_.displayName)'" }) -join ', ' }

        $access = Get-CAInvUnmanagedAccessPolicy -Policies $policies
        $keptOutOff = @($policies | Where-Object {
            -not (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and (Test-CAInvPolicyModernClients $_) -and
            @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -eq 0 -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'All') -and (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None'
        })

        $definitions = @(
            @{ Name = 'Sign-in frequency'; Need = 'a sign-in frequency of 7 days or less'; Path = 'signInFrequency'; Allow = @('DeviceFilter') }
            @{ Name = 'Browser session'; Need = 'a browser session that is never persistent'; Path = 'persistentBrowser'; Allow = @('DeviceFilter', 'ClientApps') }
        )
        $controls = foreach ($definition in $definitions) {
            $own = [ordered]@{ Proven = @(); Unclear = @(); Narrowed = @(); Off = @() }
            $listed = [System.Collections.Generic.List[object]]::new()
            foreach ($policy in @($policies | Where-Object { Get-CAInvProperty $_ "sessionControls.$($definition.Path).isEnabled" $false } | Sort-Object displayName)) {
                $reach = (Get-CAInvUnmanagedDeviceReach -Policy $policy).Reach
                $reason = if (Test-CAInvPolicyBlocks $policy) { 'No, the policy blocks' }
                elseif (-not (Test-CAInvPolicyIncludesApplication -Policy $policy -Application 'All')) { 'No, not all resources' }
                elseif ($definition.Path -eq 'signInFrequency' -and ($null -eq (Get-CAInvSignInFrequencyHour -Policy $policy) -or (Get-CAInvSignInFrequencyHour -Policy $policy) -gt 168)) { 'No, not 7 days or less' }
                elseif ($definition.Path -eq 'persistentBrowser' -and [string](Get-CAInvProperty $policy 'sessionControls.persistentBrowser.mode' '') -ne 'never') { 'No, not never persistent' }
                elseif ($definition.Path -eq 'persistentBrowser' -and -not (Test-BrowserClient $policy)) { 'No, not for the browser' }
                elseif ($reach -eq 'None') { 'No, the device filter does not apply to unregistered devices' }
                elseif (-not (Test-CAInvPolicyEnabled $policy)) { 'No, report-only or off' }
                elseif (@(Get-CAInvPolicyNarrowing -Policy $policy -Allow $definition.Allow).Count -gt 0) { "No, narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $policy -Allow $definition.Allow | ForEach-Object Label) -join ', ')" }
                elseif ($reach -ne 'All') { 'To judge, the device filter' }
                else { 'Yes' }
                if ($reason -eq 'Yes') { $own.Proven += $policy }
                elseif ($reason -eq 'To judge, the device filter') { $own.Unclear += $policy }
                elseif ($reason -like 'No, narrowed by *') { $own.Narrowed += $policy }
                elseif ($reason -eq 'No, report-only or off') { $own.Off += $policy }
                $listed.Add([pscustomobject]@{ Policy = $policy; Reason = $reason })
            }
            # A user who only gets in from a managed device has no session on an unmanaged one.
            $proven = [System.Collections.Generic.List[object]]::new()
            Add-Missing $proven (@($own.Proven) + @($access.Proven))
            $unclear = [System.Collections.Generic.List[object]]::new()
            Add-Missing $unclear (@($own.Unclear) + @($access.Unclear))
            $narrowed = [System.Collections.Generic.List[object]]::new()
            Add-Missing $narrowed (@($own.Narrowed) + @($access.Narrowed))
            # Policies per device platform count together when no platform is left out.
            $byPlatform = @($own.Narrowed | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow @($definition.Allow + 'Platforms')).Count -eq 0 })
            $platformProven = [System.Collections.Generic.List[object]]::new()
            Add-Missing $platformProven (@($byPlatform | Where-Object { (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -eq 'All' }) + @($access.ProvenPlatform))
            $platformUnclear = [System.Collections.Generic.List[object]]::new()
            Add-Missing $platformUnclear (@($byPlatform | Where-Object { $_ -notin $platformProven }) + @($access.UnclearPlatform))
            $slices = @(Get-CAInvPlatformSlice -Policies @($platformProven))
            $allSlices = @(Get-CAInvPlatformSlice -Policies @(@($platformProven) + @($platformUnclear)))
            [pscustomobject]@{
                Slices = $slices; AllSlices = $allSlices
                Together = @(if ($slices.Count -gt 0) { $platformProven })
                Judge = @(@($unclear) + @(if ($allSlices.Count -gt 0) { $platformUnclear }))
                Name = $definition.Name; Need = $definition.Need; Allow = $definition.Allow; Listed = $listed
                Proven = @($proven); Unclear = @($unclear); Narrowed = @($narrowed); Own = $own
                Verdict = ''; Text = ''; Coverage = $null; ProvenCovered = ''
            }
        }

        $users = $null
        $usersError = ''
        foreach ($control in $controls) {
            $notCounted = @($control.Listed | Where-Object { $_.Reason -ne 'Yes' -and $_.Reason -ne 'To judge, the device filter' })
            function Get-NotCountedText($Items) {
                $items = @($Items | Where-Object { $_ })
                if ($items.Count -eq 0) { return '' }
                " Not counted: $(@($items | Group-Object Reason | Sort-Object Count -Descending | ForEach-Object { "$(Format-CAInvCount $_.Count 'policy' 'policies') ($($_.Name -replace '^No, ', ''))" }) -join ', ')."
            }
            if ($control.Proven.Count -eq 0 -and $control.Unclear.Count -eq 0 -and $control.AllSlices.Count -eq 0) {
                $control.Verdict = 'Failed'
                $narrowedText = if ($control.Narrowed.Count -gt 0) { " $((Get-CAInvNarrowedFinding -Policies $control.Narrowed -Allow $control.Allow -Singular 'would count' -Plural 'would count').Summary)" } else { '' }
                $control.Text = "$($control.Name): no policy that is on gives $($control.Need) for all resources on unmanaged devices.$narrowedText$(Get-NotCountedText $notCounted)"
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
                if ($first.Verdict -eq 'Passed' -or $control.Judge.Count -eq 0) {
                    $control.Verdict = $first.Verdict
                    $control.Coverage = $first
                }
                else {
                    $second = Get-CAInvUserCoverage -Policies @($control.Proven + $control.Unclear) -Users $users -Narrowed $control.Narrowed -Allow $control.Allow -GuestTypeColumn -Slices $control.AllSlices
                    $control.Verdict = if ($second.Verdict -eq 'Passed') { 'Investigate' } else { $second.Verdict }
                    $control.Coverage = if ($second.Verdict -eq 'Passed') { $first } else { $second }
                }
                # Counted with the policies a person must judge: say that this coverage is not proven.
                $judgeText = if ($control.Verdict -eq 'Failed' -and $control.Coverage -ne $first -and $first.Covered -lt $control.Coverage.Covered) {
                    $reached = @($users | Where-Object { $control.Coverage.FirstCover.ContainsKey([string]$_.id) -and -not $first.FirstCover.ContainsKey([string]$_.id) })
                    $deciding = (Get-CAInvUserOverlap -First $control.Judge -Second $control.Judge -Users $reached).FirstPolicies
                    " The coverage depends on the device filter of $(Get-Names @($control.Judge | Where-Object { $_ -in $deciding })), which a person must judge; without it $($control.ProvenCovered) users are proven covered."
                } else { '' }
                $control.Text = switch ($control.Verdict) {
                    'Failed' { "$($control.Name): not every user has $($control.Need) on unmanaged devices. $($control.Coverage.Summary)$judgeText$(Get-NotCountedText @($notCounted | Where-Object Reason -NotLike 'No, narrowed by *'))" }
                    'Skipped' { "$($control.Name): coverage could not be fully measured. $($control.Coverage.Summary)" }
                    'Investigate' { "$($control.Name): $($control.ProvenCovered) users are proven covered. The others depend on the device filter of $(Get-Names $control.Judge), which a person must judge." }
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
        $always = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled $_) -and -not (Test-CAInvPolicyBlocks $_) -and (Test-BrowserClient $_) -and
            (Get-CAInvProperty $_ 'sessionControls.persistentBrowser.isEnabled' $false) -and
            [string](Get-CAInvProperty $_ 'sessionControls.persistentBrowser.mode' '') -eq 'always' -and
            (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach -ne 'None'
        })
        $browser = $controls[1]
        if ($always.Count -gt 0 -and @(@($browser.Proven) + $browser.Together + $browser.Judge | Where-Object { $_ -in $browser.Listed.Policy }).Count -gt 0 -and $browser.Verdict -in 'Passed', 'Investigate') {
            $conflict = "$(Get-Names $always) $(if ($always.Count -eq 1) { 'makes' } else { 'make' }) the browser session always persistent, and Microsoft Learn does not say which policy wins."
            $browser.Text = if ($browser.Verdict -eq 'Investigate') { "$($browser.Text) $conflict" } else { "$($browser.Name): $conflict" }
            $browser.Verdict = 'Investigate'
        }
        else { $always = @() }

        $verdict = @('Failed', 'Skipped', 'Investigate', 'Passed' | Where-Object { $_ -in $controls.Verdict })[0]
        $counted = [System.Collections.Generic.List[object]]::new()
        foreach ($control in $controls) { Add-Missing $counted (@($control.Proven) + $control.Together + @($(if ($control.Verdict -eq 'Investigate') { $control.Judge }))) }
        $text = @($controls | Where-Object Verdict -ne 'Passed' | ForEach-Object Text) -join ' '

        $longText = ''
        if ($verdict -in 'Passed', 'Failed') {
            $long = @(@($controls[0].Own.Proven) + @($controls[0].Own.Unclear) + @($controls[0].Together) | Where-Object { (Get-CAInvSignInFrequencyHour -Policy $_) -gt 1 })
            if ($long.Count -gt 0) { $longText = " The Microsoft template uses a sign-in frequency of 1 hour; $(Format-CAInvCount $long.Count 'counted policy' 'counted policies') $(if ($long.Count -eq 1) { 'allows' } else { 'allow' }) longer." }
        }
        $offText = if ($keptOutOff.Count -gt 0 -and $verdict -ne 'Passed') { " $(Format-CAInvCount $keptOutOff.Count 'policy' 'policies') would keep unmanaged devices out but $(if ($keptOutOff.Count -eq 1) { 'is' } else { 'are' }) report-only or off, so not counted." } else { '' }

        # Extra fact, after the verdict is known; it never changes it.
        $factText = ''
        $fact = Get-CAInvSignInFact -Query "SigninLogs | where TimeGenerated > ago({days}d) and ResultType == `"0`" | $(Get-CAInvUnmanagedSignInKql)"
        # Without any successful sign-in in scope the log says nothing.
        if ($fact.Read -and $fact.Rows.Count -gt 0 -and [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -gt 0) {
            $signIns = [long]$fact.Rows[0].SignIns
            $factText = if ($signIns -gt 0) { " In the last $($fact.Days) days there were $signIns successful interactive sign-ins by $([long]$fact.Rows[0].Users) users from a device that is not managed." }
            else { " The logs of the last $($fact.Days) days show no successful interactive sign-in from a device that is not managed." }
        }

        $expected = 'Every enabled user gets a sign-in frequency of 7 days or less and a browser session that is never persistent on unmanaged devices, from policies that are on for all resources, or can only get in from a compliant or hybrid joined device. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        $slim = @($policies | Where-Object { $_ -in $counted -or (Get-CAInvProperty $_ 'sessionControls.signInFrequency.isEnabled' $false) -or (Get-CAInvProperty $_ 'sessionControls.persistentBrowser.isEnabled' $false) } |
            ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; state = $_.state; deviceFilter = Get-CAInvProperty $_ 'conditions.devices.deviceFilter' $null; sessionControls = Get-CAInvProperty $_ 'sessionControls' $null; grantControls = Get-CAInvProperty $_ 'grantControls' $null } })
        $affected = @(if ($counted.Count -gt 0) { $counted } else { $controls | ForEach-Object { $_.Listed } | ForEach-Object { $_.Policy } | Sort-Object id -Unique })

        function Get-CoverageRow($Items) {
            foreach ($control in $Items) {
                foreach ($row in @($control.Coverage.Rows)) {
                    if (-not $row) { continue }
                    $out = [ordered]@{ Control = $control.Name }
                    foreach ($property in $row.PSObject.Properties) { $out[$property.Name] = $property.Value }
                    [pscustomobject]$out
                }
            }
        }
        function Get-PolicyRow($Items) {
            foreach ($control in $Items) {
                foreach ($item in $control.Listed) {
                    $row = Get-CAInvPolicyRow -Policy $item.Policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = $(if ($item.Policy -in $control.Together) { 'Yes, together with the policies for the other platforms' } else { $item.Reason }) }
                }
                foreach ($policy in @($control.Proven | Where-Object { $_ -notin $control.Listed.Policy })) {
                    $row = Get-CAInvPolicyRow -Policy $policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = 'Yes, only managed devices get in' }
                }
                foreach ($policy in @($control.Together | Where-Object { $_ -notin $control.Listed.Policy })) {
                    $row = Get-CAInvPolicyRow -Policy $policy
                    [pscustomobject]@{ Control = $control.Name; Policy = $row.Policy; State = $row.State; Counted = 'Yes, together with the policies for the other platforms' }
                }
            }
        }

        if ($verdict -eq 'Passed') {
            $notes = @($controls | ForEach-Object { $_.Coverage.Note } | Select-Object -Unique) -join ''
            return Complete-CAInvTest -Passed $true -Summary "Every enabled user has a sign-in frequency of 7 days or less and a browser session that is never persistent on unmanaged devices, or can only get in from a managed device.$notes$(Get-CAInvExcludedApplicationNote -Policies @($counted))$longText$factText" -Table @(Get-PolicyRow $controls) -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $slim
        }
        if ($verdict -eq 'Failed') {
            $failed = @($controls | Where-Object Verdict -eq 'Failed')
            $table = @(Get-CoverageRow $failed)
            if ($table.Count -eq 0) { $table = @(Get-PolicyRow $failed) }
            return Complete-CAInvTest -Passed $false -Summary "Sessions on unmanaged devices are not limited for every user: missing is $(@($failed | ForEach-Object Need) -join ' and '). $text$offText$longText$factText" -Table $table -MaxRows 100 -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $(if ($failed[0].Coverage) { $failed[0].Coverage.Evidence } else { $slim })
        }
        if ($verdict -eq 'Skipped') {
            return Complete-CAInvTest -Skipped -Summary "$text$offText$factText" -Table @(Get-CoverageRow @($controls | Where-Object Verdict -eq 'Skipped')) -MaxRows 100 -Evidence $slim
        }
        $rows = @(foreach ($control in @($controls | Where-Object Verdict -eq 'Investigate')) {
            foreach ($policy in @($control.Judge) + @($always | Where-Object { $control.Name -eq $browser.Name -and $_ -notin $control.Judge })) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $reach = Get-CAInvUnmanagedDeviceReach -Policy $policy
                [pscustomobject]@{
                    Control = $control.Name; Policy = $row.Policy; State = $row.State
                    'Device filter' = "$($reach.Mode): $($reach.Rule)"
                    'To judge' = if ($policy -in $always) { 'Always persistent: does it apply to users on unmanaged devices?' } elseif ($reach.Reach -eq 'Part') { 'Unregistered ones, not every registered one' } else { 'Cannot be told from the rule' }
                    'Proven covered' = "$($control.ProvenCovered) users"
                }
            }
        })
        Complete-CAInvTest -Investigate -Summary "Sessions on unmanaged devices need a judgement. $text$offText$factText" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $slim
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether sessions on unmanaged devices are limited could not be checked: $($_.Exception.Message)" }
}
