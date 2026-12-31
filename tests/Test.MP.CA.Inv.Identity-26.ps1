function Test-MpCAInvIdentity26 {
    [MaesterTest(Id='MP.CA.Inv.Identity-26',Title='Guest sessions limited to 24 hours',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1539',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # External members have user type Member, so they are not guests here.
        $guests = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest', 'internalGuest')
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No guests' -Summary 'No enabled guest was read (B2B collaboration guests and local guests), so there is no guest session to judge.' -Evidence @([pscustomobject]@{ guests = @() }) -Fix 'Nothing to fix: there is no enabled guest to judge.' }

        function Get-LimitText($Policy) {
            if (Test-CAInvPolicyBlocks -Policy $Policy) { return 'Block' }
            if (-not (Test-CAInvSignInFrequencyKnown -Policy $Policy)) { return 'Not known' }
            $hours = Get-CAInvSignInFrequencyHour -Policy $Policy
            if ($hours -eq 0) { 'Every time' } else { "$hours hours" }
        }
        $countable = [System.Collections.Generic.List[object]]::new()
        $other = [System.Collections.Generic.List[object]]::new()
        # A browser policy or an apps policy is one part of the client apps. Together the parts cover every modern client (E09).
        function Test-OnePart($Policy) {
            $types = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
            'all' -notin $types -and ('browser' -in $types) -ne ('mobileAppsAndDesktopClients' -in $types)
        }
        foreach ($policy in @($policies | Where-Object { $_ })) {
            $blocks = Test-CAInvPolicyBlocks -Policy $policy
            $hours = Get-CAInvSignInFrequencyHour -Policy $policy
            if (-not $blocks -and -not (Test-CAInvSignInFrequencyKnown -Policy $policy)) { $other.Add([pscustomobject]@{ Policy = $policy; Reason = 'No, the interval is not known' }); continue }
            if (-not $blocks -and $null -eq $hours) { continue }
            $byClient = Test-OnePart $policy
            $narrow = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow @(if ($byClient) { 'ClientApps' }))
            $platformOnly = $narrow.Count -gt 0 -and @(Get-CAInvPolicyNarrowing -Policy $policy -Allow @('Platforms'; if ($byClient) { 'ClientApps' })).Count -eq 0
            # A block for part of the sign-ins (a country, a risk, a legacy client) says nothing about session lifetime.
            if ($blocks -and $narrow.Count -gt 0 -and -not $platformOnly) { continue }
            $all = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All'
            $enabled = Test-CAInvPolicyEnabled -Policy $policy
            $reason = if (-not $blocks -and $hours -gt 24) { 'No, longer than 24 hours' }
                elseif (-not $all -and (-not $enabled -or ($narrow.Count -gt 0 -and -not $platformOnly))) { 'No, not all resources' }
                elseif (-not $enabled) { 'No, report-only or off' }
                elseif ($narrow.Count -gt 0 -and -not $platformOnly) { "No, narrowed by $(@($narrow | ForEach-Object Label) -join ', ')" }
                else { '' }
            if ($reason) {
                if ($all -or -not $blocks) { $other.Add([pscustomobject]@{ Policy = $policy; Reason = $reason }) }
                continue
            }
            $excluded = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ })
            $countable.Add([pscustomobject]@{
                    Policy = $policy; Blocks = $blocks; All = $all; ByPlatform = $platformOnly; ByClient = $byClient
                    Plain = $all -and -not $platformOnly -and -not $byClient -and $excluded.Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $policy)
                })
        }
        # An application that a policy excludes must be covered by another policy, and platforms count together.
        # The apps that Learn recommends to exclude and the accepted ones are the exception.
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-26'
        $recommended = @(Get-CAInvLearnAppExclusion -Guest)
        $acceptedText = Get-CAInvAcceptedAppText -Policies @($countable | ForEach-Object Policy) -Accepted $accepted -Recommended $recommended
        $missing = @()
        $limited = @($countable | Where-Object ByPlatform).Count -gt 0
        $clientLimited = @($countable | Where-Object ByClient).Count -gt 0
        $slices = @(Get-CAInvPolicySlice -Policies @($countable | ForEach-Object Policy) -Platform:$limited -ClientApp:$clientLimited -Application -IgnoreApplication @($recommended + @($accepted.Names)) -Missing ([ref]$missing))
        $plain = @($countable | Where-Object Plain | ForEach-Object Policy)
        $proof = @(@($plain) + @($slices | ForEach-Object { $_.Policies }) | Sort-Object id -Unique)
        foreach ($item in @($countable | Where-Object { $_.Policy -notin $proof })) {
            if ($item.Blocks -and -not $item.All) { continue }
            # A browser or apps policy for all resources says which client app it covers, and a platform limit too (brief B6).
            $clientOnly = if ('browser' -in @(Get-CAInvProperty $item.Policy 'conditions.clientAppTypes' @())) { 'only for browsers' } else { 'only for mobile apps and desktop clients' }
            $reason = if ($item.ByClient -and $item.All) { if ($item.ByPlatform) { "No, $clientOnly, and narrowed by device platforms" } else { "No, $clientOnly" } }
                elseif ($item.ByPlatform -and $item.All) { 'No, narrowed by device platforms' }
                else { 'No, not all resources' }
            $other.Add([pscustomobject]@{ Policy = $item.Policy; Reason = $reason })
        }

        # Policies on custom roles are not enforced (Microsoft Learn).
        $narrowed = @($other | Where-Object { $_.Reason -like 'No, narrowed by *' } | ForEach-Object Policy)
        $groups = @{}
        $roles = @{}
        function Test-ReachesGuest($Policy, [string[]] $State) {
            $scope = ConvertTo-CAInvUserScope -Policy $Policy -Groups $groups -Roles $roles
            foreach ($guest in $guests) {
                if ((Test-CAInvUserInScope -Scope $scope -UserId ([string]$guest.id) -GuestType (Get-CAInvUserGuestType -User $guest) -Groups $groups -Roles $roles).State -in $State) { return $true }
            }
            $false
        }

        function Get-LimitRow($Policy, $Reason) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Sign-in frequency' = Get-LimitText $Policy; Counted = $Reason }
        }
        $expected = 'Every enabled guest must sign in again within 24 hours, or is blocked, by policies that are on, on all resources, at every sign-in.'
        $link = [ordered]@{ 'Conditional Access adaptive session lifetime policies' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-session-lifetime' }
        $settings = [ordered]@{
            'Users, include'   = 'Guest or external users: B2B collaboration guest users and Local guest users'
            'Target resources' = 'All resources'
            'Session'          = 'Sign-in frequency: Periodic reauthentication, 1 day'
        }
        $coverage = if ($proof.Count -gt 0) { Get-CAInvUserCoverage -Policies $plain -Users $guests -Slices $slices -Narrowed $narrowed -GuestTypeColumn }
        $facts = [ordered]@{}
        if ($acceptedText) { $facts['Accepted'] = $acceptedText.Trim() }
        $policyRows = @(
            foreach ($policy in $proof) { Get-LimitRow $policy $(if ($policy -in $plain) { 'Yes' } elseif (Test-OnePart $policy) { "Yes, for $(if ('browser' -in @(Get-CAInvProperty $policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" } else { 'Yes, together with the other policies' }) }
            foreach ($item in $other) { Get-LimitRow $item.Policy $item.Reason }
        )
        $judged = @($proof) + @($other | ForEach-Object Policy)
        # Policies that would count if their interval is within 24 hours. They decide only when no other policy covers every guest.
        # They can also count together with other policies, per platform and per resource, the same as above.
        $unsure = @($other | Where-Object Reason -eq 'No, the interval is not known' | ForEach-Object Policy | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow @('Platforms'; if (Test-OnePart $_) { 'ClientApps' })).Count -eq 0
            })
        if ($unsure.Count -gt 0 -and (-not $coverage -or $coverage.Verdict -ne 'Passed')) {
            $either = @(@($countable | ForEach-Object Policy) + $unsure)
            $perPlatform = @($either | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ClientApps).Count -gt 0 }).Count -gt 0
            $maybeSlices = @(Get-CAInvPolicySlice -Policies $either -Platform:$perPlatform -ClientApp:(@($either | Where-Object { Test-OnePart $_ }).Count -gt 0) -Application -IgnoreApplication @($recommended + @($accepted.Names)))
            $maybePlain = @(@($plain) + @($unsure | Where-Object {
                        @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $_) -and
                        @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                        @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ }).Count -eq 0
                    }))
            $used = @($maybePlain) + @($maybeSlices | ForEach-Object { $_.Policies })
            $unsure = @($unsure | Where-Object { $_ -in $used })
            # A block for one resource is not in the table until it counts together with these policies.
            $beside = @($countable | ForEach-Object Policy | Where-Object { $_ -in $used -and $_ -notin $judged })
            $judged = @($judged) + $beside
            $acceptedText = Get-CAInvAcceptedAppText -Policies $either -Accepted $accepted -Recommended $recommended
            if ($unsure.Count -gt 0 -and $acceptedText) { $facts['Accepted'] = $acceptedText.Trim() }
        }
        if ($unsure.Count -gt 0 -and (-not $coverage -or $coverage.Verdict -ne 'Passed')) {
            $maybe = Get-CAInvUserCoverage -Policies $maybePlain -Users $guests -Slices $maybeSlices -Narrowed $narrowed -GuestTypeColumn
            if ($maybe.Verdict -eq 'Passed') {
                # Which of them decide, and which other policies count only together with those.
                $support = @($countable | ForEach-Object Policy | Where-Object { $_ -in $used -and $_ -notin $proof })
                $needed = @(Get-CAInvDecidingPolicy -Policies $maybePlain -Judge @($support + $unsure) -Users $guests -Slices $maybeSlices)
                # None is needed when only emergency accounts are left, but then no policy proves the limit either.
                if ($needed.Count -eq 0) { $needed = @($support + $unsure) }
                $judge = @($unsure | Where-Object { $_ -in $needed })
                $policyRows = @(
                    foreach ($policy in $proof) { Get-LimitRow $policy $(if ($policy -in $plain) { 'Yes' } else { 'Yes, together with the other policies' }) }
                    foreach ($item in $other) {
                        Get-LimitRow $item.Policy $(if ($item.Policy -in $judge) { 'To judge, the interval is not known' } elseif ($item.Policy -in $support -and $item.Policy -in $needed) { 'Yes, if the policies to judge count' } else { $item.Reason })
                    }
                    foreach ($policy in @($beside | Where-Object { $_ -in $needed })) { Get-LimitRow $policy 'Yes, if the policies to judge count' }
                )
                return Complete-CAInvIntervalReview -Policy $judge -Lead 'every guest has to sign in again within 24 hours' -Limit 'Periodic reauthentication, 1 day or less, or Every time' -PolicyTable $policyRows -Table $maybe.ShortRows -Fact $facts -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $judged); guests = @(Get-CAInvGuestEvidenceUser $guests); coverage = @($maybe.Evidence) }) -Link $link
            }
            if ($maybe.Verdict -eq 'Skipped') {
                return Complete-CAInvUserCoverage -Guest -Coverage $maybe -Lead 'Not every guest has to sign in again within 24 hours.' -Expected $expected -AffectedObjects @(@($proof) + $unsure) -PolicyTable $policyRows -Fact $facts -EvidencePolicy $judged -Link $link -Permission $permission
            }
        }
        if ($proof.Count -eq 0) {
            # Name only the policies that reach a guest, or that may because a group or role cannot be read.
            $reaching = @($other | Where-Object { Test-ReachesGuest $_.Policy 'Covered', 'Unknown' })
            $policyRows = @($reaching | ForEach-Object { Get-LimitRow $_.Policy $_.Reason })
            $facts = [ordered]@{}
            $facts['Guests'] = "$(Format-CAInvCount $guests.Count 'enabled guest') judged."
            if ($reaching.Count -eq 0) { $facts['Policies'] = 'No policy that reaches a guest sets a sign-in frequency or blocks all resources.' }
            # An app id gets its name for display only.
            function Get-OpenName([string] $Label) {
                if ($Label -eq 'apps') { return 'mobile apps and desktop clients' }
                foreach ($id in @([regex]::Matches($Label, '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}') | ForEach-Object Value)) {
                    try {
                        $name = [string](Get-CAInvProperty -InputObject @(Read-CAInvGraph -Uri 'servicePrincipals' -QueryParameters @{ '$filter' = "appId eq '$id'"; '$select' = 'displayName' })[0] -Path 'displayName' -Default '')
                        if ($name) { $Label = $Label.Replace($id, "$name ($id)") }
                    }
                    catch { Write-Verbose "Name of app $id not read: $($_.Exception.Message)" }
                }
                $Label
            }
            if ($countable.Count -gt 0) { $facts['Open'] = "No counted policy covers: $(@($missing | ForEach-Object { Get-OpenName $_ }) -join '; ')." }
            if ($acceptedText) { $facts['Accepted'] = $acceptedText.Trim() }
            $lead = if ($countable.Count -eq 0) { 'No policy that is on makes guests sign in again within 24 hours on all resources.' }
                else { "Not every guest has to sign in again within 24 hours: $(Format-CAInvCount $missing.Count 'resource, platform or client app' 'resources, platforms or client apps') $(if ($missing.Count -eq 1) { 'stays' } else { 'stay' }) open." }
            $link2 = 'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
            $longer = @($reaching | Where-Object Reason -eq 'No, longer than 24 hours' | ForEach-Object { [string]$_.Policy.displayName })
            $narrow = @($reaching | Where-Object { $_.Reason -like 'No, narrowed by *' -and @(Get-CAInvPolicyNarrowing -Policy $_.Policy | Where-Object { $_.Condition -like '*Risk' }).Count -eq 0 } | ForEach-Object { [string]$_.Policy.displayName })
            $ready = @($reaching | Where-Object { $_.Reason -eq 'No, report-only or off' -and -not (Test-CAInvPolicyBlocks -Policy $_.Policy) -and @(Get-CAInvPolicyNarrowing -Policy $_.Policy).Count -eq 0 } | ForEach-Object { [string]$_.Policy.displayName })
            # A limit on a policy for more than guests would reach employees too, so such a policy is not changed or switched on.
            $wide = @($reaching | Where-Object { $_.Reason -in 'No, longer than 24 hours', 'No, report-only or off' -and -not (Test-CAInvPolicyBlocks -Policy $_.Policy) -and -not (Test-CAInvPolicyOnlyGuests $_.Policy) } | ForEach-Object { [string]$_.Policy.displayName })
            $ready = @($ready | Where-Object { $_ -notin $wide })
            $notOn = @($reaching | Where-Object { $_.Reason -eq 'No, longer than 24 hours' -and -not (Test-CAInvPolicyEnabled $_.Policy) }).Count -gt 0
            $longer = @($longer | Where-Object { $_ -notin $wide })
            $fix = if ($countable.Count -gt 0) {
                $platforms = @((ConvertTo-CAInvPlatformMap -Policies @($countable | ForEach-Object Policy)).Keys)
                $openClients = @($missing | Where-Object { $_ -in 'browser', 'apps' })
                # The client app step only when the halves reach every guest. A half for others does not cover them, so the step is
                # a policy for all resources instead. A policy for one app or one platform is no half of all resources.
                $halves = @($countable | Where-Object { $_.All -and -not $_.ByPlatform -and (Test-OnePart $_.Policy) } | ForEach-Object Policy)
                $halfCoverage = if ($halves.Count -gt 0) { Get-CAInvUserCoverage -Policies $halves -Users $guests }
                $halvesReach = $halfCoverage -and ($halfCoverage.Verdict -eq 'Passed' -or $halfCoverage.Total -eq 0)
                $openApps =@($missing | Where-Object { $_ -notin $platforms -and $_ -notmatch 'all other resources' -and $_ -notin $openClients })
                $openPlatforms = @($missing | Where-Object { $_ -match ' on ' -or ($_ -split ', ')[0] -in $platforms })
                $blockedApps = @($countable | Where-Object { $_.Blocks -and @(Get-CAInvProperty -InputObject $_.Policy -Path 'conditions.applications.excludeApplications' -Default @()).Count -gt 0 })
                $steps = @(
                    if ($openApps.Count -gt 0) { "For each app under Open: $(if ($blockedApps.Count -eq 0 -and @($countable | Where-Object { -not (Test-CAInvPolicyOnlyGuests $_.Policy) }).Count -eq 0) { 'remove its exclusion, or ' })create a policy for guests with a sign-in frequency of 1 day for that app." }
                    if ($openClients.Count -gt 0 -and $halvesReach) { "Create a policy for guests on **All resources** with a sign-in frequency of 1 day for **Client apps**: $(@($openClients | ForEach-Object { if ($_ -eq 'apps') { 'Mobile apps and desktop clients' } else { 'Browser' } }) -join ', '). Leave the policy that is on as it is." }
                    if ((@($missing | Where-Object { $_ -match 'all other resources' }).Count -gt 0) -or ($openClients.Count -gt 0 -and -not $halvesReach)) { 'Create a policy for guests on **All resources** with a sign-in frequency of 1 day.' }
                    if ($openPlatforms.Count -gt 0) { 'For each platform under Open: create a policy for guests with a sign-in frequency of 1 day for that platform. Leave the policies that are on as they are.' }
                    # The apps of a filter have no id to accept.
                    if (@($openApps | Where-Object { $_ -notlike '*apps matched by an application filter*' }).Count -gt 0) { 'To accept an app on purpose, add `MP.CA.Inv.Identity-26|<app id>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`.' }
                )
                Format-CAInvFix -Goal "close what stays open next to $(Format-CAInvFixName @($countable | ForEach-Object { [string]$_.Policy.displayName }))." -Steps (@($(if ($openApps.Count -gt 0) { $link2 } else { 'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy**.' })) + $steps) -Link $link
            }
            elseif ($longer.Count -gt 0) {
                Format-CAInvFix -Goal "shorten the sign-in frequency of $(Format-CAInvFixName $longer)." -Steps @(
                    $link2
                    'Under **Session** > **Sign-in frequency**, select **Periodic reauthentication** of 1 day or less.'
                    'Check that the policy includes all guests and targets all resources.'
                    if ($notOn) { 'If it is not on: check **Policy impact** in **Report-only**, then set it to **On**.' }
                ) -Link $link
            }
            else {
                $leave = if ($wide.Count -gt 0) { "Leave $(Format-CAInvFixName $wide) unchanged: a 24-hour limit there also reaches employees." }
                Get-CAInvPolicyFix -Goal 'create a policy that makes guests sign in again within 24 hours.' -Settings $settings -First $leave -Narrowed $narrow -Ready $ready -Link $link
            }
            $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence @($other | ForEach-Object Policy)); guests = @(Get-CAInvGuestEvidenceUser $guests) })
            return Complete-CAInvTest -Passed $false -Summary $lead -PolicyTable $policyRows -Fact $facts -Expected $expected -AffectedObjects @($reaching | ForEach-Object Policy) -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        if ($coverage.Verdict -ne 'Passed') {
            # Guests are never added to a policy that blocks.
            $blockFix = if (@($proof | Where-Object { -not (Test-CAInvPolicyBlocks -Policy $_) }).Count -eq 0) {
                Get-CAInvPolicyFix -Goal 'create a policy that makes guests sign in again within 24 hours.' -Settings $settings -WatchOut @(Get-CAInvCoverageWatchOut -Coverage $coverage) -Link $link
            }
            return Complete-CAInvUserCoverage -Guest -Fix $blockFix -Coverage $coverage -Lead 'Not every guest has to sign in again within 24 hours.' -Expected $expected -AffectedObjects $proof -PolicyTable $policyRows -Fact $facts -EvidencePolicy $judged -Goal 'bring the guests in the table under a policy that already limits the session to 24 hours.' -Link $link -Permission $permission
        }
        $covering = @($proof | Where-Object { Test-ReachesGuest $_ 'Covered' })
        if ($coverage.Note) { $facts['Guests'] = $coverage.Note.Trim() }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $judged); guests = @(Get-CAInvGuestEvidenceUser $guests); coverage = @($coverage.Evidence) })
        Complete-CAInvTest -Passed $true -Summary "Every enabled guest has to sign in again within 24 hours, through $(Format-CAInvCount $covering.Count 'policy' 'policies')." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact $facts -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The session lifetime of guests could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies and users can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
