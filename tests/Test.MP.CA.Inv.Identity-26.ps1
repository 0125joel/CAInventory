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
        $counted = [System.Collections.Generic.List[object]]::new()
        $byPlatform = [System.Collections.Generic.List[object]]::new()
        $other = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in @($policies | Where-Object { $_ })) {
            $blocks = Test-CAInvPolicyBlocks -Policy $policy
            $hours = Get-CAInvSignInFrequencyHour -Policy $policy
            if (-not $blocks -and $null -eq $hours) { continue }
            $narrow = @(Get-CAInvPolicyNarrowing -Policy $policy)
            $platformOnly = $narrow.Count -gt 0 -and @(Get-CAInvPolicyNarrowing -Policy $policy -Allow Platforms).Count -eq 0
            # A block for part of the sign-ins (a country, a risk, a legacy client) says nothing about session lifetime.
            if ($blocks -and $narrow.Count -gt 0 -and -not $platformOnly) { continue }
            $all = Test-CAInvPolicyIncludesApplication -Policy $policy -Application 'All'
            if ($blocks -and -not $all) { continue }
            $reason = if (-not $blocks -and $hours -gt 24) { 'No, longer than 24 hours' }
                elseif (-not $all) { 'No, not all resources' }
                elseif (-not (Test-CAInvPolicyEnabled -Policy $policy)) { 'No, report-only or off' }
                elseif ($narrow.Count -gt 0) { "No, narrowed by $(@($narrow | ForEach-Object Label) -join ', ')" }
                else { 'Yes' }
            if ($reason -eq 'Yes') { $counted.Add($policy); continue }
            if ($platformOnly -and $all -and (Test-CAInvPolicyEnabled -Policy $policy) -and ($blocks -or $hours -le 24)) { $byPlatform.Add($policy) }
            $other.Add([pscustomobject]@{ Policy = $policy; Reason = $reason })
        }
        # Policies per device platform count together when no platform is left out.
        $slices = @(Get-CAInvPlatformSlice -Policies @($byPlatform))
        $slicePolicies = @($slices | ForEach-Object { $_.Policies } | Sort-Object id -Unique)
        $proof = @(@($counted) + $slicePolicies)
        $other = @($other | Where-Object { $_.Policy -notin $slicePolicies })

        function Get-LimitRow($Policy, $Reason) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Sign-in frequency' = Get-LimitText $Policy; Counted = $Reason }
        }
        $expected = 'Every enabled guest is included, and not excluded, by a policy that is on for all resources, sets no narrowing condition and requires a sign-in frequency of 24 hours or less (or every time), or blocks. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($proof.Count -eq 0) {
            # Name only the policies that reach a guest, or that may because a group or role cannot be read.
            $groups = @{}
            $roles = @{}
            $reaching = @(foreach ($item in $other) {
                    $scope = ConvertTo-CAInvUserScope -Policy $item.Policy -Groups $groups -Roles $roles
                    foreach ($guest in $guests) {
                        $state = (Test-CAInvUserInScope -Scope $scope -UserId ([string]$guest.id) -GuestType (Get-CAInvUserGuestType -User $guest) -Groups $groups -Roles $roles).State
                        if ($state -in 'Covered', 'Unknown') { $item; break }
                    }
                })
            $named = if ($reaching.Count -gt 0) { " Not counted: $(@($reaching | ForEach-Object { "'$($_.Policy.displayName)' ($($_.Reason -replace '^No, '))" }) -join ', ')." } else { '' }
            return Complete-CAInvTest -Passed $false -Summary "No policy that is on makes guests sign in again within 24 hours on all resources.$named" -Table @($reaching | ForEach-Object { Get-LimitRow $_.Policy $_.Reason }) -Expected $expected -AffectedObjects @($reaching | ForEach-Object Policy) -AffectedObjectType ConditionalAccess
        }
        $narrowed = @($other | Where-Object { $_.Reason -like 'No, narrowed by *' } | ForEach-Object Policy)
        $coverage = Get-CAInvUserCoverage -Policies @($counted) -Users $guests -Slices $slices -Narrowed $narrowed -GuestTypeColumn
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every guest has to sign in again within 24 hours.' -Expected $expected -AffectedObjects $proof
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($proof | ForEach-Object { Get-LimitRow $_ $(if ($_ -in $counted) { 'Yes' } else { 'Yes, together with the policies for the other platforms' }) }) }
        Complete-CAInvTest -Passed $true -Summary "Every enabled guest has to sign in again within 24 hours, through $(Format-CAInvCount $proof.Count 'policy' 'policies').$($coverage.Note)$(Get-CAInvExcludedApplicationNote -Policies $proof)" -Table $rows -AffectedObjects $proof -AffectedObjectType ConditionalAccess -Evidence $proof
    }
    catch { Complete-CAInvTest -Investigate -Summary "The session lifetime of guests could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies and users can be read.' }
}
