function Test-MpCAInvIdentity26 {
    [MaesterTest(Id='MP.CA.Inv.Identity-26',Title='Guest sessions limited to 24 hours',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1539',Control='cis-m365:5.2.2.13',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # External members have user type Member, so they are not guests here.
        $guests = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest', 'internalGuest')
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No guests' -Summary 'No enabled guest was read (B2B collaboration guests and local guests), so there is no guest session to judge.' }

        function Get-LimitText($Policy) {
            if (Test-CAInvPolicyBlocks -Policy $Policy) { return 'Block' }
            $hours = Get-CAInvSignInFrequencyHour -Policy $Policy
            if ($hours -eq 0) { 'Every time' } else { "$hours hours" }
        }
        $countable = [System.Collections.Generic.List[object]]::new()
        $other = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in @($policies | Where-Object { $_ })) {
            $blocks = Test-CAInvPolicyBlocks -Policy $policy
            $hours = Get-CAInvSignInFrequencyHour -Policy $policy
            if (-not $blocks -and $null -eq $hours) { continue }
            $narrow = @(Get-CAInvPolicyNarrowing -Policy $policy)
            $platformOnly = $narrow.Count -gt 0 -and @(Get-CAInvPolicyNarrowing -Policy $policy -Allow Platforms).Count -eq 0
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
                    Policy = $policy; Blocks = $blocks; All = $all; ByPlatform = $platformOnly
                    Plain = $all -and -not $platformOnly -and $excluded.Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $policy)
                })
        }
        # An application that a policy excludes must be covered by another policy, and platforms count together.
        # The apps that Learn recommends to exclude and the accepted ones are the exception.
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-26'
        $recommended = @(Get-CAInvLearnAppExclusion -Guest)
        $acceptedText = Get-CAInvAcceptedAppText -Policies @($countable | ForEach-Object Policy) -Accepted $accepted -Recommended $recommended
        $missing = @()
        $limited = @($countable | Where-Object ByPlatform).Count -gt 0
        $slices = @(Get-CAInvPolicySlice -Policies @($countable | ForEach-Object Policy) -Platform:$limited -Application -IgnoreApplication @($recommended + @($accepted.Names)) -Missing ([ref]$missing))
        $plain = @($countable | Where-Object Plain | ForEach-Object Policy)
        $proof = @(@($plain) + @($slices | ForEach-Object { $_.Policies }) | Sort-Object id -Unique)
        foreach ($item in @($countable | Where-Object { $_.Policy -notin $proof })) {
            if ($item.Blocks -and -not $item.All) { continue }
            $reason = if ($item.ByPlatform -and $item.All) { 'No, narrowed by device platforms' } else { 'No, not all resources' }
            $other.Add([pscustomobject]@{ Policy = $item.Policy; Reason = $reason })
        }

        # Policies on custom roles are not enforced (Microsoft Learn).
        $narrowed = @($other | Where-Object { $_.Reason -like 'No, narrowed by *' } | ForEach-Object Policy)
        $custom = @(
            try { Get-CAInvCustomRoleId -Policies @(@($countable | ForEach-Object Policy) + $narrowed) }
            catch {
                # Without a counted policy the result is Failed, whatever the roles are.
                if ($proof.Count -gt 0 -or -not (Test-CAInvReadError $_)) { throw }
            }
        )
        $groups = @{}
        $roles = @{}
        foreach ($id in $custom) { $roles[$id] = @{ Set = [System.Collections.Generic.HashSet[string]]::new(); Error = '' } }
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
        $expected = 'Every enabled guest is included, and not excluded, by a policy that is on, sets no narrowing condition and requires a sign-in frequency of 24 hours or less (or every time), or blocks, for all resources. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($proof.Count -eq 0) {
            # Name only the policies that reach a guest, or that may because a group or role cannot be read.
            $reaching = @($other | Where-Object { Test-ReachesGuest $_.Policy 'Covered', 'Unknown' })
            $named = if ($reaching.Count -gt 0) { " Not counted: $(@($reaching | ForEach-Object { "'$($_.Policy.displayName)' ($($_.Reason -replace '^No, '))" }) -join ', ')." } else { '' }
            $lead = if ($countable.Count -eq 0) { 'No policy that is on makes guests sign in again within 24 hours on all resources.' }
                else { "Not every guest has to sign in again within 24 hours. No counted policy covers: $($missing -join '; ')." }
            return Complete-CAInvTest -Passed $false -Summary "$lead$named$acceptedText" -Table @($reaching | ForEach-Object { Get-LimitRow $_.Policy $_.Reason }) -Expected $expected -AffectedObjects @($reaching | ForEach-Object Policy) -AffectedObjectType ConditionalAccess
        }
        $coverage = Get-CAInvUserCoverage -Policies $plain -Users $guests -Slices $slices -Narrowed $narrowed -GuestTypeColumn -IgnoreRoleId $custom
        if ($coverage.Verdict -ne 'Passed') {
            $coverage.Summary = "$($coverage.Summary)$acceptedText"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every guest has to sign in again within 24 hours.' -Expected $expected -AffectedObjects $proof
        }
        $covering = @($proof | Where-Object { Test-ReachesGuest $_ 'Covered' })
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($covering | ForEach-Object { Get-LimitRow $_ $(if ($_ -in $plain) { 'Yes' } else { 'Yes, together with the other policies' }) }) }
        Complete-CAInvTest -Passed $true -Summary "Every enabled guest has to sign in again within 24 hours, through $(Format-CAInvCount $covering.Count 'policy' 'policies').$($coverage.Note)$acceptedText" -Table $rows -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $covering
    }
    catch { Complete-CAInvTest -Investigate -Summary "The session lifetime of guests could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies and users can be read.' }
}
