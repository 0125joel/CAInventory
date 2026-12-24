function Test-MpCAInvCondition05 {
    [MaesterTest(Id='MP.CA.Inv.Condition-05',Title='Resilience defaults stay on',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $disabled = @($policies | Where-Object {
            Get-CAInvProperty $_ 'sessionControls.disableResilienceDefaults' $false
        })
        if ($disabled.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No policy turns off resilience defaults.' -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix 'Nothing to fix.'
        }
        # First whether the policy can apply at all: with target None or without any user it turns nothing off.
        # Learn (resilience defaults): an outage service cannot read who is in a group or role, so such a policy then also stops
        # people outside it. So a policy that names a group or role always counts, whoever is in it or excluded.
        # Learn: the backup service serves no guest users (resilience defaults) and no service principals (backup authentication
        # system), and Conditional Access does not apply to managed identities. Such a policy takes nothing away. A local guest
        # signs in to its own tenant, so that type counts. A guest type that this pack does not know counts too.
        $external = 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider'
        function Get-IdleReason($Policy) {
            $nothing = 'No, it applies to nobody or to no resource'
            if (Test-CAInvPolicyNoTarget $Policy) { return $nothing }
            $identity = Get-CAInvPolicyIdentity -Policy $Policy
            $in = $identity.Include
            $out = $identity.Exclude
            if (-not $identity.Known -or $in.Groups.Count + $in.Roles.Count -gt 0) { return '' }
            if ((Get-CAInvPolicyReachesNobody -Policy $Policy) -eq 'Yes') {
                if ($identity.Workload) { return 'No, the backup service does not serve workload identities' }
                return $nothing
            }
            # What is left after the exclusions by name or guest type. An excluded group takes nobody away: see above.
            if ($in.All -or $identity.UserFilter) { return '' }
            if (-not $out.AgentAll -and ($in.AgentAll -or $identity.AgentFilter -or @($in.Agents | Where-Object { $_ -notin $out.Agents -and $_ -notin $out.Users }).Count -gt 0)) { return '' }
            $types = @($in.Guests | Where-Object { -not (Test-CAInvGuestIncluded -Guest $_ -In $out.Guests) } | ForEach-Object Type)
            if (@($types | Where-Object { $_ -notin $external }).Count -gt 0) { return '' }
            $people = @($in.Users | Where-Object { $_ -notin $out.Users -and $_ -notin $out.Agents })
            if ($people.Count -gt 0) {
                $directory = @{}
                foreach ($user in @(Read-CAInvDirectoryUser)) { $directory[[string]$user.id] = $user }
                $unread = $false
                foreach ($id in $people) {
                    $kind = if ($out.AgentAll) { Get-CAInvAccountKind -UserId $id } else { 'User' }
                    if ($kind -eq 'Agent') { continue }
                    # An account that is not in the directory has no known type, so it counts.
                    $type = Get-CAInvUserGuestType -User $directory[$id]
                    if ($type -and (Test-CAInvGuestIncluded -Guest ([pscustomobject]@{ Type = $type; Tenants = @() }) -In $out.Guests)) { continue }
                    if ($type -notin $external) {
                        if ($kind -ne 'Unknown') { return '' }
                        # It may be the account of an agent, and those are left out.
                        $unread = $true
                    }
                    $types += $type
                }
                if ($unread) { throw 'Which accounts belong to agents could not be read, and a policy names a user and leaves out all accounts of agents.' }
            }
            if ($types.Count -eq 0) { return $nothing }
            'No, the backup service does not serve external users'
        }
        $idleReason = @{}
        $readError = $null
        foreach ($policy in @($disabled | Where-Object { $_.state -eq 'enabled' })) {
            # A failed read of the users matters only when no other policy already decides.
            try { $idleReason[[string]$policy.id] = Get-IdleReason $policy }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $readError = $_
                $idleReason[[string]$policy.id] = 'Not known, the accounts in it could not all be read'
            }
        }
        $idle = @($disabled | Where-Object { $idleReason[[string]$_.id] })
        $rows = @($disabled | Sort-Object displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($_ -in $idle) { $idleReason[[string]$_.id] } elseif ($_.state -ne 'enabled') { "No, $($row.State.ToLowerInvariant())" } else { 'Yes' }) }
        })
        # Only a policy that is on reduces resilience now; a report-only or off policy passes the setting on when it is turned on.
        $active = @($disabled | Where-Object { $_.state -eq 'enabled' -and $_ -notin $idle })
        if ($active.Count -eq 0) {
            if ($readError) { throw $readError }
            # A policy that is off can still get an effect; one that is on and reaches nobody the service helps cannot.
            $waiting = @($disabled | Where-Object { $_.state -ne 'enabled' }).Count -gt 0
            $facts = [ordered]@{}
            if ($waiting) { $facts['Once it is on'] = 'An outage of the sign-in service can then stop access to the apps in the policy. With a group or role in the policy also for people outside it.' }
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $disabled.Count 'policy' 'policies') $(if ($disabled.Count -eq 1) { 'turns' } else { 'turn' }) off resilience defaults, but $(if ($disabled.Count -eq 1) { 'that has' } else { 'they have' }) no effect$(if ($waiting) { ' yet' }). The column Counted says why." -Table $rows -Fact $facts -AffectedObjects $disabled -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $disabled) -Fix 'Nothing to fix.'
        }
        $fix = Format-CAInvFix -Goal "turn resilience defaults back on in $(Format-CAInvFixName @($active | Sort-Object displayName | ForEach-Object displayName))." -Steps @(
            'Go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.'
            'Under **Session**, clear **Disable resilience defaults** and save.'
            if ($disabled.Count -gt $active.Count) { 'Do the same for the other policies in the table, before someone turns them on or changes whom or what they are for.' }
        ) -WatchOut 'If someone turned this off on purpose, ask why first.' -Link ([ordered]@{ 'Resilience defaults' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults' })
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $active.Count 'policy' 'policies') that $(if ($active.Count -eq 1) { 'is' } else { 'are' }) on $(if ($active.Count -eq 1) { 'turns' } else { 'turn' }) off resilience defaults, so sessions do not keep working during an outage of the primary sign-in service." -Table $rows -Expected 'No policy turns off resilience defaults.' -AffectedObjects $disabled -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $disabled) -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Resilience defaults could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All') }
}
