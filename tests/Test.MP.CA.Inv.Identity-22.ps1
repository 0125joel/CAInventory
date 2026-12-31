function Test-MpCAInvIdentity22 {
    [MaesterTest(Id='MP.CA.Inv.Identity-22',Title='Security info registration protected',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # A browser policy and an apps policy together cover every modern client (E09). Each one is a part; the slices decide.
        function Test-OnePart($Policy) {
            $types = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
            'all' -notin $types -and ('browser' -in $types) -ne ('mobileAppsAndDesktopClients' -in $types)
        }
        $registration = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and ((Test-CAInvPolicyModernClients -Policy $_) -or (Test-OnePart $_)) -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains 'urn:user:registersecurityinfo'
        })
        $qualifying = [System.Collections.Generic.List[object]]::new()
        $narrowed = [System.Collections.Generic.List[object]]::new()
        $parts = [System.Collections.Generic.List[object]]::new()
        $action = 'urn:user:registersecurityinfo'
        $targeting = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains $action } | Sort-Object { [string]$_.displayName })
        # MFA, a strength and a managed device each protect the registration, so with OR every chosen control has to be one of them.
        $proof = 'mfa', 'authenticationStrength', 'compliantDevice', 'domainJoinedDevice'
        function Test-Protects($Policy) { (Test-CAInvPolicyBlocks -Policy $Policy) -or (Test-CAInvPolicyRequiresControl -Policy $Policy -Control $proof) }
        # Microsoft's template includes any location and leaves out the trusted ones: all of them, the MFA trusted IPs (this id,
        # which Graph does not list) or a named location that is marked as trusted. A failed read of the named locations is kept,
        # because it matters only when the verdict depends on which locations are trusted.
        $trusted = @{ AllTrusted = ''; '00000000-0000-0000-0000-000000000000' = '' }
        $places = @{ Read = $false; Error = $null; Name = @{} }
        function Get-Place($Policy, [string] $Side) { @(Get-CAInvConditionValue -Policy $Policy -Path "locations.$($Side)Locations") }
        function Read-Place($Policies) {
            $named = @($Policies | ForEach-Object { Get-Place $_ 'include'; Get-Place $_ 'exclude' } | Where-Object { $_ -ne 'All' -and -not $trusted.ContainsKey($_) })
            if ($places.Read -or $named.Count -eq 0) { return }
            $places.Read = $true
            try {
                foreach ($location in @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations')) {
                    $places.Name[[string]$location.id] = [string]$location.displayName
                    if ((Get-CAInvProperty $location 'isTrusted' $false) -eq $true) { $trusted[[string]$location.id] = '' }
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $places.Error = $_
            }
        }
        function Get-Limit($Policy) {
            Get-CAInvPolicyNarrowing -Policy $Policy -Allow Locations, ClientApps | ForEach-Object Label
            $only = @(Get-Place $Policy 'include')
            if ($only.Count -gt 0 -and $only -notcontains 'All') { 'only some locations' }
            foreach ($id in @(Get-Place $Policy 'exclude' | Where-Object { -not $trusted.ContainsKey($_) })) {
                if ($id -eq 'All') { 'leaving out every location' }
                elseif ($places.Name.ContainsKey($id)) { "leaving out '$($places.Name[$id])', which is not trusted" }
                elseif ($places.Error) { 'leaving out a location that could not be read' }
                else { 'leaving out a location that is not in the named locations' }
            }
        }
        # Policies for different locations count together: a block outside the Netherlands and MFA inside it leave nobody out.
        # Every combination of untrusted locations that a sign-in can come from needs a policy that applies there. Locations that
        # every policy names in the same way are one kind. The first slice is a sign-in from none of them: that one does not
        # depend on which locations are trusted. The others are in doubt when the named locations could not be read.
        function Get-LocationSlice($Policies) {
            $sets = @(foreach ($policy in $Policies) {
                    $in = @(Get-Place $policy 'include')
                    $out = @(Get-Place $policy 'exclude')
                    # A policy that leaves every location out never applies.
                    if ($out -notcontains 'All') { [pscustomobject]@{ Policy = $policy; In = $in; Out = $out; Any = $in.Count -eq 0 -or $in -contains 'All'; InMask = 0; OutMask = 0 } }
                })
            $first = @($sets | Where-Object Any)
            if ($first.Count -eq 0) { return }
            $kinds = [ordered]@{}
            foreach ($id in @($sets | ForEach-Object { $_.In; $_.Out } | Where-Object { $_ -ne 'All' -and -not $trusted.ContainsKey($_) } | Sort-Object -Unique)) {
                $kind = @($sets | ForEach-Object { "$($id -in $_.In)/$($id -in $_.Out)" }) -join ','
                if (-not $kinds.Contains($kind)) { $kinds[$kind] = $id }
            }
            $ids = @($kinds.Values)
            $unread = if ($places.Error) { 'location' } else { '' }
            [pscustomobject]@{ Policies = @($first | ForEach-Object Policy); Doubt = ''; DoubtVia = 'location' }
            if ($ids.Count -gt 12 -or $sets.Count -gt 60) {
                # Too many combinations to compare. Each location on its own can still prove a gap; the rest stays in doubt.
                $seen = @{}
                foreach ($id in $ids) {
                    $here = @($sets | Where-Object { ($_.Any -or $_.In -contains $id) -and $_.Out -notcontains $id } | ForEach-Object Policy)
                    $key = @($here | ForEach-Object { [string]$_.id }) -join ','
                    if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; [pscustomobject]@{ Policies = $here; Doubt = $unread; DoubtVia = 'location' } }
                }
                return [pscustomobject]@{ Policies = @(); Doubt = 'combination'; DoubtVia = $(if ($unread) { 'location' } else { 'combination' }) }
            }
            for ($k = 0; $k -lt $ids.Count; $k++) {
                foreach ($set in $sets) {
                    if ($ids[$k] -in $set.In) { $set.InMask = $set.InMask -bor (1 -shl $k) }
                    if ($ids[$k] -in $set.Out) { $set.OutMask = $set.OutMask -bor (1 -shl $k) }
                }
            }
            # Which policies apply per combination, as one bit per policy. Who is covered by some policies is also covered where more
            # of them apply, so only the smallest groups of policies are kept.
            $any = [bool[]]@($sets.Any); $inMask = [int[]]@($sets.InMask); $outMask = [int[]]@($sets.OutMask)
            $groups = @{}
            $kept = [System.Collections.Generic.List[long]]::new()
            for ($mask = 0; $mask -lt (1 -shl $ids.Count); $mask++) {
                $here = [long]0
                for ($n = 0; $n -lt $any.Count; $n++) {
                    if (-not ($outMask[$n] -band $mask) -and ($any[$n] -or ($inMask[$n] -band $mask))) { $here = $here -bor ([long]1 -shl $n) }
                }
                if ($mask -eq 0) { $kept.Add($here) } else { $groups[$here] = $true }
            }
            foreach ($here in @($groups.Keys | Sort-Object { [convert]::ToString($_, 2).Replace('0', '').Length })) {
                $known = $false
                foreach ($smaller in $kept) { if (($smaller -band $here) -eq $smaller) { $known = $true; break } }
                if ($known) { continue }
                $kept.Add($here)
                [pscustomobject]@{ Policies = @(for ($n = 0; $n -lt $sets.Count; $n++) { if ($here -band ([long]1 -shl $n)) { $sets[$n].Policy } }); Doubt = $unread; DoubtVia = 'location' }
            }
        }
        $candidates = @($registration | Where-Object { Test-Protects $_ })
        Read-Place $candidates
        $limits = @{}
        foreach ($policy in $candidates) {
            # A policy for only part of the sign-ins does not count on its own.
            $limits[[string]$policy.id] = @(Get-Limit $policy | Select-Object -Unique)
            if ($limits[[string]$policy.id].Count -gt 0) { $narrowed.Add($policy) } elseif (Test-OnePart $policy) { $parts.Add($policy) } else { $qualifying.Add($policy) }
        }
        $byPlace = @($narrowed | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow Locations, ClientApps).Count -eq 0 })
        $slices = @(if ($byPlace.Count -gt 0) { Get-LocationSlice $byPlace })
        # With a policy for one client app, the browser and the apps each need their own policies, at every location.
        $openClient = @()
        if ($parts.Count -gt 0 -or @($byPlace | Where-Object { Test-OnePart $_ }).Count -gt 0) {
            $perClient = ConvertTo-CAInvClientAppMap -Policies @(@($parts) + $byPlace)
            $openClient = @($perClient.Keys | Where-Object { $perClient[$_].Count -eq 0 })
            $found = @(foreach ($client in $perClient.Keys) { , @(Get-LocationSlice $perClient[$client]) })
            # A client app without a policy that starts from every location is open, so nothing counts together.
            $slices = @(if (@($found | Where-Object { @($_).Count -eq 0 }).Count -eq 0) { $found | ForEach-Object { $_ } })
        }
        # A combination of locations without any policy, and no doubt about it: together these policies protect nobody.
        if (@($slices | Where-Object { $_.Policies.Count -eq 0 -and -not $_.Doubt }).Count -gt 0) { $slices = @() }
        $users = @(if ($qualifying.Count + $slices.Count -gt 0) { Get-CAInvCoverageUser })
        $coverage = if ($qualifying.Count + $slices.Count -gt 0) { Get-CAInvUserCoverage -Policies $qualifying -Users $users -Narrowed $narrowed -Slices $slices }
        # They count only when they protect somebody whom no other policy protects.
        $own = @($qualifying | ForEach-Object { [string]$_.id })
        $byPlaceOnly = @(if ($coverage) { $users | Where-Object { $hit = $coverage.FirstCover[[string]$_.id]; $hit -and [string]$hit.id -notin $own } })
        $together = @(if ($byPlaceOnly.Count -gt 0) {
                $joined = @($slices | ForEach-Object Policies | Sort-Object id -Unique)
                (Get-CAInvUserOverlap -First $joined -Second $joined -Users $byPlaceOnly).FirstPolicies
            })
        $counting = @(@($qualifying) + $together)
        $expected = 'Every enabled user needs MFA, a compliant device or a block to register security information, from every location that is not trusted, through policies that are on and set no other condition.'
        $policyRows = @(foreach ($policy in $targeting) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $counted = if ($policy -in $qualifying) { 'Yes' }
                    elseif ($policy -in $together -and $policy -in $parts) { "Yes, for $(if ('browser' -in @(Get-CAInvProperty $policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" }
                    elseif ($policy -in $together) { 'Yes, together with the policies for the other locations' }
                    elseif ($policy -in $parts) { "No, only for $(if ('browser' -in @(Get-CAInvProperty $policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" }
                    # A half that is narrowed also says which client app it covers, while the other client app has no policy (brief B4).
                    elseif ($policy -in $narrowed) { "No, narrowed by $($limits[[string]$policy.id] -join ', ')$(if ($openClient.Count -gt 0 -and (Test-OnePart $policy)) { ", only for $(if ('browser' -in @(Get-CAInvProperty $policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" })" }
                    elseif (-not (Test-CAInvPolicyEnabled -Policy $policy)) { "No, $($row.State.ToLowerInvariant())" }
                    elseif (-not (Test-CAInvPolicyModernClients -Policy $policy)) { 'No, not for modern clients' }
                    else { 'No, MFA, a managed device or a block is not required' }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $counted }
            })
        $link = [ordered]@{ 'Protect security info registration' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration' }
        $watch = @(
            'Give people without a method a Temporary Access Pass first (`MP.CA.Inv.Auth-03`), or they cannot register.'
            'A Temporary Access Pass does not work for guests from another organization, so Microsoft leaves guests out of this policy. Make a second policy for all guests and external users that blocks this user action outside your trusted locations.'
        )
        $settings = [ordered]@{
            'Users, include'            = 'All users'
            'Users, exclude'            = 'Emergency accounts, the role Directory Synchronization Accounts, and all guests and external users (they need the second policy)'
            'Target resources'          = 'User actions: Register security information'
            'Conditions'                = 'None, or Locations that exclude trusted locations'
            'Grant'                     = 'Require multifactor authentication'
        }
        if (-not $coverage -and $parts.Count -gt 0 -and $openClient.Count -gt 0) {
            $openApps = if ('apps' -in $openClient) { 'Mobile apps and desktop clients' } else { 'Browser' }
            $doneApps = if ('apps' -in $openClient) { 'browsers' } else { 'mobile apps and desktop clients' }
            # The other client app is named as the step only when the halves protect every user (brief B2). Otherwise the
            # check's own conclusion, and a policy for all client apps.
            if ((Get-CAInvUserCoverage -Policies @($parts) -Users (Get-CAInvCoverageUser)).Verdict -ne 'Passed') {
                $fix = Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -WatchOut $watch -Link $link
                return Complete-CAInvTest -Passed $false -Summary 'Registering security information is not protected for every user.' -Table $policyRows -Expected $expected -AffectedObjects @($parts) -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
            }
            $settings['Conditions'] = "Client apps: $openApps. Locations: none, or exclude trusted locations"
            $fix = Get-CAInvPolicyFix -Goal 'also protect registering security information for the other client apps.' -Settings $settings -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Registering security information is protected only for $doneApps." -Table $policyRows -Expected $expected -AffectedObjects @($parts) -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
        }
        # Without a policy that counts for anybody, a proven gap is about the policies, not about the users: see below.
        if ($coverage -and ($counting.Count -gt 0 -or $parts.Count -gt 0 -or $coverage.Verdict -ne 'Failed' -or @($coverage.Unknown).Count -gt 0)) {
            if ($coverage.Verdict -ne 'Passed') {
                $vias = @(if ($coverage.Verdict -eq 'Skipped') { $coverage.Unknown | ForEach-Object { $_.Unknown.Via } })
                if ($vias -contains 'location') { throw $places.Error }
                if ($vias -contains 'combination') {
                    $fix = Get-CAInvPolicyFix -Goal 'use one policy that protects registering security information from every location.' -Settings $settings -WatchOut $watch -Link $link
                    return Complete-CAInvTest -Investigate -Undecided -Summary 'Not measured: the policies name locations in more combinations than this check can compare.' -Table $policyRows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
                }
                return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Registering security information is not protected for every user.' -Expected $expected -AffectedObjects @(if ($counting.Count -gt 0) { $counting } elseif ($parts.Count -gt 0) { $parts } else { $narrowed }) -PolicyTable $policyRows -EvidencePolicy $targeting -Goal 'bring the users in the table under a policy that already protects registration.' -WatchOut $(if (@($coverage.Uncovered | Where-Object { (Get-CAInvUserGuestType -User $_.User) -in 'b2bCollaborationGuest', 'b2bCollaborationMember' }).Count -gt 0) { $watch } else { $watch[0] }) -Link $link -Permission $permission
            }
            # Microsoft's template uses MFA or a trusted location; say so when the protection rests on the device alone.
            $deviceOnly = @($counting | Where-Object { -not (Test-CAInvPolicyRequiresMfa -Policy $_) -and (Test-CAInvPolicyRequiresControl -Policy $_ -Control 'compliantDevice', 'domainJoinedDevice') })
            $facts = [ordered]@{}
            $rest = $coverage.Note.Replace(" $($coverage.Count)", '').Trim()
            $facts['Counted'] = $coverage.Count
            if ($rest) { $facts['Users'] = $rest }
            if (@($together | Where-Object { $_ -in $byPlace }).Count -gt 0) { $facts['Locations'] = 'The policies for different locations count together: a user they protect meets one of them from every location that is not trusted.' }
            if ($deviceOnly.Count -eq $counting.Count) { $facts['Device only'] = 'The protection rests on a compliant or hybrid joined device, not on MFA. New users without a managed device cannot register. MFA as a second choice in the policy lets them in with a Temporary Access Pass.' }
            $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $targeting); users = @($coverage.Evidence) })
            $left = if ($coverage.Allowed.Count -gt 0) { "; $($coverage.Allowed.Count) $(if ($coverage.Allowed.Count -eq 1) { 'is' } else { 'are' }) left out as allowed" } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "Every user is protected when registering security information, through $(Format-CAInvCount $counting.Count 'policy' 'policies') that $(if ($counting.Count -eq 1) { 'is' } else { 'are' }) on$left." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact $facts -AffectedObjects $counting -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix 'Nothing to fix.'
        }
        if ($narrowed.Count -gt 0 -or $parts.Count -gt 0) {
            # Only the location stands in the way: change that policy itself. Only for MFA: a block or a managed device at every
            # location locks people out.
            # A half for one client app is not changed by itself while the other client app has no policy: the step is a new policy
            # for all client apps instead (brief B4).
            $direct = @($byPlace | Where-Object { (Test-CAInvPolicyRequiresMfa -Policy $_) -and -not ($openClient.Count -gt 0 -and (Test-OnePart $_)) })
            $limited = @(@($narrowed) + @($parts))
            $finding = Get-CAInvNarrowedFinding -Policies $limited -Singular 'protects registering security information' -Plural 'protect registering security information'
            $fix = if ($direct.Count -gt 0) {
                Format-CAInvFix -Goal "make $(Format-CAInvFixName @($direct | ForEach-Object displayName)) apply to every location that is not trusted." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    'Under **Network**, include **Any network or location**, and exclude only **All trusted networks and locations**. The policy then reaches more sign-ins: make the change in a second policy in **Report-only** first, and check its **Policy impact**.'
                    'Is a location that you left out your own network? Mark it as trusted under **Named locations**. A country cannot be trusted.'
                    'Check that **Users** includes all users, and use **What If** for one of them.'
                ) -WatchOut $watch -Link $link
            }
            else { Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -Narrowed @($limited | ForEach-Object displayName) -WatchOut $watch -Link $link }
            return Complete-CAInvTest -Passed $false -Summary $finding.Summary -Table $policyRows -Expected $expected -AffectedObjects $limited -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
        }
        if ($registration.Count -gt 0) {
            $rows = @($registration | ForEach-Object {
                    $row = Get-CAInvPolicyRow -Policy $_
                    $asked = @(Get-CAInvPolicyControl -Policy $_ | Where-Object { $_ -in $proof })
                    [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'What is missing' = $(if (Test-CAInvPolicyWeakStrength -Policy $_) { 'The authentication strength is not MFA' } elseif ($asked.Count -gt 0) { 'Another control also satisfies it (OR)' } else { 'Requires no MFA, compliant device or block' }) }
                })
            Read-Place $registration
            $partly = @($registration | Where-Object { @(Get-Limit $_).Count -gt 0 })
            $fix = Format-CAInvFix -Goal "make $(Format-CAInvFixName @($registration | ForEach-Object displayName)) ask for proof of identity." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                Get-CAInvWeakStrengthNote -Policies $registration -Step -Other 'Clear the other controls that are chosen, except a compliant or hybrid joined device.'
                if (@($registration | Where-Object { -not (Test-CAInvPolicyWeakStrength -Policy $_) }).Count -gt 0) { 'Under **Grant**, select **Require multifactor authentication** and choose **Require all the selected controls**.' }
                if ($partly.Count -gt 0) { "$(Format-CAInvFixName @($partly | ForEach-Object displayName)) also $(if ($partly.Count -eq 1) { 'applies' } else { 'apply' }) to only part of the sign-ins ($(@($partly | ForEach-Object { Get-Limit $_ } | Select-Object -Unique) -join ', ')). Take that condition out as well, first in a second policy in **Report-only**. Only trusted locations may be left out." }
                'Check that **Users** includes all users, and use **What If** for one of them.'
            ) -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $registration.Count 'policy' 'policies') that $(if ($registration.Count -eq 1) { 'is' } else { 'are' }) on $(if ($registration.Count -eq 1) { 'targets' } else { 'target' }) registering security information, but none requires MFA, a compliant device or a block." -Table $rows -Expected $expected -AffectedObjects $registration -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $targeting) -Fix $fix
        }
        # Name policies that target the action but are not on, as the other checks do.
        $notOn = @($targeting | Where-Object { -not (Test-CAInvPolicyEnabled -Policy $_) })
        if ($notOn.Count -gt 0) {
            $rows = @($notOn | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            # Only a policy that would count once on is offered to switch on, so not one with a location that cannot be read.
            Read-Place $notOn
            $ready = @($notOn | Where-Object { (Test-Protects $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and @(Get-Limit $_).Count -eq 0 })
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -Ready @($ready | ForEach-Object displayName) -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary "No policy that is on protects registering security information. $(Format-CAInvCount $notOn.Count 'policy' 'policies') $(if ($notOn.Count -eq 1) { 'targets' } else { 'target' }) it in report-only or off." -Table $rows -Expected $expected -AffectedObjects $notOn -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $notOn) -Fix $fix
        }
        $fix = Get-CAInvPolicyFix -Goal 'create a policy that protects registering security information for all users.' -Settings $settings -WatchOut $watch -Link $link
        Complete-CAInvTest -Passed $false -Summary "None of your $(Format-CAInvCount $policies.Count 'policy' 'policies') protects registering security information." -Fact ([ordered]@{ Policies = 'No policy targets the user action Register security information.' }) -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security info registration protection could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
