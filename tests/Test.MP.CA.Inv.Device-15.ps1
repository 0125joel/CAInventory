function Test-MpCAInvDevice15 {
    [MaesterTest(Id='MP.CA.Inv.Device-15',Title='App protection required on iOS and Android',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-approved-app-or-app-protection',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'Organization.Read.All'
    $platforms = 'android', 'iOS'
    $expected = 'Every enabled internal user is covered on iOS and on Android, for all resources, by a policy that is on and asks for app protection, or for app protection or an approved client app, or by a block.'
    $link = [ordered]@{
        'Require app protection policy'   = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-approved-app-or-app-protection'
        'Migrate the approved client app' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app'
    }
    $settings = [ordered]@{
        'Users, include'                = 'All users'
        'Users, exclude'                = 'Emergency accounts, guests and external users'
        'Target resources'              = 'All resources'
        'Conditions > Device platforms' = 'Android and iOS'
        'Grant'                         = 'Require app protection policy'
    }
    # Device-09 and Device-11 check the app protection policies in Intune. Without them the new policy locks people out.
    $first = 'Check with `MP.CA.Inv.Device-09` and `MP.CA.Inv.Device-11` that every user has an Intune app protection policy for iOS and Android. Otherwise the policy locks people out.'
    # Microsoft retired the approved client app for new policies on 30 June 2026, so a new policy asks for app protection alone.
    $watch = 'Since 30 June 2026 the approved client app cannot be chosen in a new policy. A new policy asks for app protection alone.'
    $open = @()
    $rows = @()

    # The grant that proves app protection: a block, or app protection (compliantApplication) with nothing that replaces it. An
    # approved client app alone is no proof, because Microsoft retired it for new policies, and a compliant device alone does not
    # ask for app protection.
    function Test-Device15Grant {
        param($Policy)
        (Test-CAInvPolicyBlocks -Policy $Policy) -or
            ((@(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) -contains 'compliantApplication') -and
            (Test-CAInvPolicyRequiresControl -Policy $Policy -Control 'compliantApplication', 'approvedApplication'))
    }
    # A policy for only legacy clients, for no sign-in or for only an authentication context does not count.
    # Platforms and client apps are not narrowing here: both are split in the slices. Every other condition narrows.
    function Test-Device15Shape {
        param($Policy)
        $client = ConvertTo-CAInvClientAppMap -Policies @($Policy)
        -not (Test-CAInvPolicyOnlyStepUp -Policy $Policy) -and -not (Test-CAInvPolicyNoTarget -Policy $Policy) -and
            (@($client.browser).Count + @($client.apps).Count) -gt 0 -and
            @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow Platforms, ClientApps).Count -eq 0
    }
    function Test-Device15Mention {
        param($Policy)
        $controls = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @())
        ('compliantApplication' -in $controls) -or ('approvedApplication' -in $controls)
    }
    function Get-Device15Platforms {
        param($Policy)
        $map = ConvertTo-CAInvPlatformMap -Policies @($Policy)
        @($platforms | Where-Object { @($map[$_]).Count -gt 0 })
    }
    function Get-Device15Row {
        param($Policy)
        $row = Get-CAInvPolicyRow -Policy $Policy
        $builtIn = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @())
        $applies = @(Get-Device15Platforms -Policy $Policy)
        $client = ConvertTo-CAInvClientAppMap -Policies @($Policy)
        $reasons = @(
            if (-not (Test-CAInvPolicyEnabled -Policy $Policy)) { $row.State.ToLowerInvariant() }
            if (-not (Test-Device15Grant -Policy $Policy)) {
                if ('compliantApplication' -in $builtIn) { 'also accepts another control' }
                elseif ('approvedApplication' -in $builtIn) { 'only an approved client app, which is retired' }
                else { 'does not ask for app protection' }
            }
            if (Test-CAInvPolicyOnlyStepUp -Policy $Policy) { 'only for an authentication context' }
            if (Test-CAInvPolicyNoTarget -Policy $Policy) { 'applies to no sign-in' }
            if ((@($client.browser).Count + @($client.apps).Count) -eq 0) { 'only for legacy clients' }
            if ($applies.Count -eq 0) { 'not for Android or iOS' }
            foreach ($label in @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow Platforms, ClientApps | ForEach-Object Label)) { "narrowed by $label" }
        )
        $target = Get-CAInvPolicyTarget -Policy $Policy
        $counted = if ($reasons.Count -gt 0) { "No, $($reasons -join '; ')" }
            elseif (-not $target.All) { 'Yes, for the chosen resources only' }
            else { 'Yes' }
        [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Platforms = $(if ($applies.Count -gt 0) { $applies -join ', ' } else { 'none' }); Counted = $counted }
    }
    # The verdict for a platform without app protection for every user: proven, so it stays Failed when users cannot be read.
    function Complete-Device15Open {
        $facts['Open'] = $open -join '; '
        $openPlatforms = @($open | ForEach-Object { ($_ -split ', ')[0] } | Select-Object -Unique)
        Complete-CAInvTest -Passed $false -Summary "Not every user needs app protection on iOS and Android. Open on $($openPlatforms -join ' and ')." -PolicyTable $rows -Fact $facts -Expected $expected -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix (Get-CAInvPolicyFix -Goal 'require app protection for all users on iOS and Android.' -Settings $settings -Ready $ready -First $first -WatchOut $watch -Link $link)
    }
    $facts = [ordered]@{}
    $pool = @()
    $ready = @()
    $evidence = @()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Device-15'
        # A policy that asks for app protection, or blocks, and applies to browsers or apps on iOS or Android. Only the ones that are on count.
        $candidates = @($policies | Where-Object { (Test-Device15Grant -Policy $_) -and (Test-Device15Shape -Policy $_) -and @(Get-Device15Platforms -Policy $_).Count -gt 0 })
        $pool = @($candidates | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        # Off or report-only policies that ask for app protection for both platforms, every client and every resource. Only those are named to switch on.
        $ready = @($candidates | Where-Object {
                    $target = Get-CAInvPolicyTarget -Policy $_
                    -not (Test-CAInvPolicyEnabled -Policy $_) -and (Test-Device15Mention -Policy $_) -and $target.All -and -not $target.LeavesOut -and
                        (Test-CAInvPolicyModernClients -Policy $_) -and @(Get-Device15Platforms -Policy $_).Count -eq $platforms.Count
                } | ForEach-Object { [string]$_.displayName })
        # Every policy that asks for app protection or an approved client app, and every block that counts.
        $shown = @($policies | Where-Object { (Test-Device15Mention -Policy $_) -or ($_ -in $pool -and (Test-CAInvPolicyBlocks -Policy $_)) } | Sort-Object { [string]$_.displayName })
        $rows = @($shown | ForEach-Object { Get-Device15Row -Policy $_ })
        $evidence = @([pscustomobject]@{ policiesRead = $policies.Count; policies = @(Get-CAInvPolicyEvidence $shown) })
        $acceptedText = (Get-CAInvAcceptedAppText -Policies $pool -Accepted $accepted).Trim()
        if ($acceptedText) { $facts['Accepted apps'] = $acceptedText }

        if ($pool.Count -eq 0) {
            if ($shown.Count -eq 0) { $facts['Policies'] = 'None asks for app protection or an approved client app, or blocks.' }
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that requires app protection for all users on iOS and Android.' -Settings $settings -Ready $ready -First $first -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on requires app protection on iOS and Android.' -PolicyTable $rows -Fact $facts -Expected $expected -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }

        # Per platform the policies that apply to it, slices per client app and per resource. Accepted apps may be left out.
        $map = ConvertTo-CAInvPlatformMap -Policies $pool
        $slices = @()
        foreach ($platform in $platforms) {
            $own = @($map[$platform])
            if ($own.Count -eq 0) { $open += "$platform, all sign-ins"; continue }
            $missing = @()
            $part = @(Get-CAInvPolicySlice -Policies $own -ClientApp -Application -IgnoreApplication @($accepted.Names) -Missing ([ref]$missing))
            $open += @($missing | ForEach-Object { "$platform, $_" })
            foreach ($slice in $part) {
                # The slice keeps every property it has, Doubt included; only the label gets the platform in front.
                $copy = [ordered]@{}
                foreach ($property in $slice.PSObject.Properties) { $copy[$property.Name] = $property.Value }
                $copy.Platform = "$platform, $($slice.Platform)"
                $slices += [pscustomobject]$copy
            }
        }
        # A platform or resource without a policy is open for everyone: the users are not needed for that verdict.
        if ($open.Count -gt 0) { return Complete-Device15Open }

        $users = @(Get-CAInvCoverageUser | Where-Object { (Get-CAInvUserGuestType -User $_) -notin 'b2bCollaborationGuest', 'b2bCollaborationMember' })
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'There is no enabled internal user to judge.' -PolicyTable $rows -Fact $facts -Fix 'Nothing to fix: there is no user to judge.' -Evidence $evidence
        }
        $coverage = Get-CAInvUserCoverage -Policies @() -Slices $slices -Users $users -Allow Platforms, ClientApps
        if ($coverage.Verdict -eq 'Passed') {
            return Complete-CAInvTest -Passed $true -Summary "Every enabled internal user is covered on iOS and on Android, for all resources. $($coverage.Count)" -PolicyTable $rows -Table $coverage.ShortRows -MaxRows 60 -Fact $facts -AffectedObjects $pool -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policiesRead = $policies.Count; policies = @(Get-CAInvPolicyEvidence $shown); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
        }
        $fix = Get-CAInvPolicyFix -Goal 'require app protection for all users on iOS and Android.' -Settings $settings -Ready $ready -First $first -WatchOut $watch -Link $link
        Complete-CAInvUserCoverage -Coverage $coverage -Lead 'App protection on iOS and Android is not required for every user.' -Expected $expected -AffectedObjects $pool -PolicyTable $rows -EvidencePolicy $shown -Fact $facts -Fix $fix -Permission $permission
    }
    catch {
        # A gap that was proven before the read failed stays Failed. Otherwise nothing is proven and the read is Review required.
        if ($open.Count -gt 0 -and (Test-CAInvReadError $_)) { return Complete-Device15Open }
        Complete-CAInvTest -Investigate -Summary "App protection on iOS and Android could not be checked: $($_.Exception.Message)" -Expected $expected -Fix (Get-CAInvReadFix -Permission $permission)
    }
}
