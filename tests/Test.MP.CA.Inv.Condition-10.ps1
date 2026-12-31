function Test-MpCAInvCondition10 {
    [MaesterTest(Id='MP.CA.Inv.Condition-10',Title='CA policy blocks legacy authentication',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre=('T1078.004','T1110.003'),Control=('cis-m365:5.2.2.3','cisa-scuba:MS.AAD.1.1'),Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $legacyTypes = @('exchangeActiveSync', 'other')
        # Microsoft's template targets all resources. For Exchange ActiveSync, Learn says Exchange Online should be the only app, so that counts too.
        # Excluded users and groups are not judged.
        function Get-CoveredType($Policy) {
            $target = Get-CAInvPolicyTarget -Policy $Policy
            $whole = $target.All -and -not $target.LeavesOut
            # An application filter that leaves apps out can leave out Exchange Online too.
            $exchange = (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application '00000002-0000-0ff1-ce00-000000000000') -and -not (Test-CAInvPolicyFiltersAppsOut $Policy)
            @(@(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @()) | Where-Object { $_ -in $legacyTypes -and ($whole -or ($_ -eq 'exchangeActiveSync' -and $exchange)) } | Sort-Object -Unique)
        }
        $blocking = @($policies | Where-Object {
            # A block for a group or for some users counts too: the coverage below decides per user (E07, as Condition-07 does).
            $_.state -eq 'enabled' -and
            @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in @('exchangeActiveSync', 'other') }).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'block'
        })
        # A block for one authentication flow, location, platform or risk level leaves the other legacy sign-ins open.
        $narrowed = @($blocking | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'ClientApps').Count -gt 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $narrowed })
        # A policy that blocks legacy clients only on part of the resources is listed with the narrowed ones.
        $partial = @($blocking | Where-Object { @(Get-CoveredType $_).Count -eq 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $partial })
        $link = [ordered]@{ 'Block legacy authentication' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication' }
        $settings = [ordered]@{
            'Users, include'           = 'All users'
            'Users, exclude'           = 'Emergency accounts'
            'Target resources'         = 'All resources, without exclusions'
            'Conditions > Client apps' = 'Exchange ActiveSync clients and Other clients, nothing else'
            'Grant'                    = 'Block access'
        }
        $impactNote = '`MP.CA.Inv.Condition-11` shows who still uses legacy clients and would be blocked.'
        if ($blocking.Count -eq 0) {
            # The steps make a policy wider, so they name only policies that are meant for all users.
            $narrowed = @($narrowed | Where-Object { @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' })
            $partial = @($partial | Where-Object { @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' })
            $summary = 'No single policy that is on blocks legacy authentication for all users.'
            $expected = 'A policy that is on blocks Exchange ActiveSync clients and other legacy clients for all users, on all resources, without another condition.'
            if ($narrowed.Count -gt 0) { $summary += " $(Format-CAInvCount $narrowed.Count 'policy blocks' 'policies block') legacy clients, but only for part of the sign-ins." }
            if ($partial.Count -gt 0) { $summary += " $(Format-CAInvCount $partial.Count 'policy blocks' 'policies block') legacy clients, but only for part of the resources." }
            # Every policy that names a legacy client type, with why it does not count.
            $near = @($policies | Where-Object { @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in $legacyTypes }).Count -gt 0 } | Sort-Object { [string]$_.displayName })
            $ready = [System.Collections.Generic.List[string]]::new()
            $rows = @(foreach ($policy in $near) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $labels = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow 'ClientApps' | ForEach-Object Label)
                $reasons = @(
                    if ($policy.state -ne 'enabled') { $row.State.ToLowerInvariant() }
                    if (@(Get-CAInvProperty $policy 'grantControls.builtInControls' @()) -notcontains 'block') { 'does not block' }
                    if (@(Get-CAInvProperty $policy 'conditions.users.includeUsers' @()) -notcontains 'All') { 'not for all users' }
                    if ($labels.Count -gt 0) { "narrowed by $($labels -join ', ')" }
                    if (@(Get-CoveredType $policy).Count -eq 0) { 'part of the resources' }
                )
                if ($reasons.Count -eq 1 -and $policy.state -ne 'enabled' -and @(Get-CoveredType $policy).Count -eq 2) { $ready.Add([string]$policy.displayName) }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($reasons.Count -eq 0) { 'Yes' } else { "No, $($reasons -join '; ')" }) }
            })
            $facts = [ordered]@{}
            if ($near.Count -eq 0) { $facts['Policies'] = 'None has Exchange ActiveSync clients or Other clients as a condition.' }
            # All resources on a policy that also holds browser or mobile clients would block everyone.
            $legacyOnly = @($partial | Where-Object { @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -notin $legacyTypes }).Count -eq 0 })
            $fix = if ($narrowed.Count -eq 0 -and $partial.Count -gt 0) {
                Format-CAInvFix -Goal 'create a separate policy that blocks legacy authentication on all resources.' -Steps @(
                    "Leave $(Format-CAInvFixName @($partial | ForEach-Object displayName)) as $(if ($partial.Count -eq 1) { 'it is' } else { 'they are' })$(if ($legacyOnly.Count -lt $partial.Count) { ': other client apps are in there too, so **All resources** would block everyone' })."
                    'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                    'Leave the new policy in **Report-only** and use **Policy impact** to see whose sign-ins it would change.'
                    'Set the new policy to **On**.'
                ) -Settings $settings -WatchOut $impactNote -Link $link
            }
            else { Get-CAInvPolicyFix -Goal 'create a policy that blocks legacy authentication for all users.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -Ready $ready -WatchOut $impactNote -Link $link }
            $both = @($narrowed) + @($partial)
            $evidence = @([pscustomobject]@{ policiesRead = $policies.Count; legacyPolicies = @(Get-CAInvPolicyEvidence $near) })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $both -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        $policyRows = @($blocking | Sort-Object displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $types = @(Get-CoveredType $_)
            $covers = @(@(if ('exchangeActiveSync' -in $types) { 'Exchange ActiveSync' }; if ('other' -in $types) { 'Other legacy clients' }))
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Blocks = $covers -join ', ' }
        })
        # An excluded user is not judged, so the result names who the block does not reach.
        $leftOut = @($blocking | Sort-Object displayName | ForEach-Object { $side = Get-CAInvPolicyUserSideText -Policy $_ -Side exclude; if ($side) { "'$($_.displayName)' leaves out $side" } }) -join '; '
        $allUsers = "all users$(if ($leftOut) { ', apart from the users it leaves out' })"
        $passFacts = [ordered]@{}
        if ($leftOut) { $passFacts['Left out'] = "$leftOut. That policy excludes them." }
        $policyEvidence = @(Get-CAInvPolicyEvidence $blocking)
        $policyDates = @($blocking | ForEach-Object { [pscustomobject]@{ id = $_.id; createdDateTime = Get-CAInvProperty $_ 'createdDateTime'; modifiedDateTime = Get-CAInvProperty $_ 'modifiedDateTime' } })
        # Microsoft's template blocks both legacy client types; blocking only one leaves the other way in.
        $blockedTypes = @($blocking | ForEach-Object { Get-CoveredType $_ } | Sort-Object -Unique)
        if ($blockedTypes.Count -lt 2) {
            $missing = if ('other' -in $blockedTypes) { 'Exchange ActiveSync clients' } else { 'other legacy clients such as IMAP, POP and SMTP' }
            $missingName = if ('other' -in $blockedTypes) { 'Exchange ActiveSync clients' } else { 'Other clients' }
            # A policy that is on is not widened: a new policy shows first in Report-only whom it would block.
            $steps = @('Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                'Leave the new policy in **Report-only**, check **Policy impact**, then set it to **On**.')
            $fix = Format-CAInvFix -Goal "also block $missingName for all users." -Steps $steps -Settings $settings -WatchOut $impactNote -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Legacy authentication is only partly blocked: no single policy that is on blocks $missing for all users." -Table $policyRows -Expected 'Policies that are on block both Exchange ActiveSync clients and other legacy clients for all users.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fix $fix
        }
        # Policies count together per user and per legacy client type, as Condition-07 does: a user that no block for a type reaches is
        # Failed, also when an excluded group leaves that user out of the one block. Emergency and Directory Synchronization Accounts are left out.
        $users = @(Get-CAInvCoverageUser)
        $perType = @(foreach ($type in 'exchangeActiveSync', 'other') {
                $typed = @($blocking | Where-Object { $type -in @(Get-CoveredType $_) })
                [pscustomobject]@{ Type = $type; Typed = $typed; Coverage = Get-CAInvUserCoverage -Policies $typed -Users $users -Narrowed $narrowed -Allow 'ClientApps' }
            })
        # A proven gap for one type wins over a type that is not measured.
        $pick = @($perType | Where-Object { $_.Coverage.Verdict -eq 'Failed' }) + @($perType | Where-Object { $_.Coverage.Verdict -ne 'Passed' }) | Select-Object -First 1
        if ($pick) {
            return Complete-CAInvUserCoverage -Block -Coverage $pick.Coverage -Lead 'Legacy authentication is not blocked for every user.' -Expected 'Every enabled user, except emergency and Directory Synchronization Accounts, is covered by a policy that is on and blocks Exchange ActiveSync clients and other legacy clients for all users.' -AffectedObjects $pick.Typed -PolicyTable $policyRows -EvidencePolicy $policies -Goal "bring the users in the table under a policy that already blocks $(if ($pick.Type -eq 'exchangeActiveSync') { 'Exchange ActiveSync clients' } else { 'other legacy clients' })." -WatchOut $impactNote -Link $link
        }
        $history = Read-CAInvSignInHistory
        $signins = @($history.Rows)
        $impactDays = [int](Get-MtSetting -Name 'CAInventory.ImpactLookbackDays' -Default 14)
        if ($impactDays -lt 1 -or $impactDays -gt 30) { throw 'CAInventory.ImpactLookbackDays must be a whole number of days between 1 and 30.' }
        # Microsoft Learn (Block legacy authentication with Conditional Access, step 5) also checks the non-interactive sign-ins.
        $nonInteractive = @()
        $nonInteractiveError = $null
        $nonInteractiveEmpty = $false
        try {
            $read = Read-CAInvLegacyNonInteractiveSignIn -Days $impactDays
            $nonInteractive = @($read.Rows)
            $nonInteractiveEmpty = -not $read.HasData
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $nonInteractiveError = $_.Exception.Message
        }
        if ($signins.Count -eq 0 -and $nonInteractiveEmpty) {
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-ins returned' -Summary 'A policy blocks legacy authentication, but no sign-ins were returned, so it is unclear whether legacy clients still get in.' -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fact (Add-CAInvNotReadFact -History $history) -Fix (Format-CAInvFix -Goal 'get sign-ins that the check can judge.' -Steps @(
                'Give the account or app that runs Maester the Microsoft Graph permission `AuditLog.Read.All`; the sign-in logs need Microsoft Entra ID P1.'
                'Run the test again after users have signed in.'
            ))
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins) + @(Get-CAInvSuccessfulLegacySignIn -SignIn $nonInteractive)
        $logs = "Interactive, $($history.Period); non-interactive, last $impactDays days."
        $readFix = Get-CAInvLegacyFix -Permission 'AuditLog.Read.All'
        $emptyFix = Format-CAInvFix -Goal 'get non-interactive sign-ins that the check can judge.' -Steps @(
            "Check in **Entra ID** > **Monitoring & health** > **Sign-in logs** > **User sign-ins (non-interactive)** that the log holds sign-ins of the last $impactDays days."
            'Run the test again.'
        )
        # An empty interactive log does not prove that nobody uses a legacy client.
        $interactiveEmpty = @{
            Skipped = $true; SkipReason = 'No interactive sign-ins returned'; Summary = 'The interactive sign-in log returned no sign-ins, so legacy use after the block is not established.'
            AffectedObjects = $blocking; AffectedObjectType = 'ConditionalAccess'; Evidence = $policyEvidence; Fact = (Add-CAInvNotReadFact -History $history)
            Fix = (Format-CAInvFix -Goal 'get interactive sign-ins that the check can judge.' -Steps @(
                    'Check in **Entra ID** > **Monitoring & health** > **Sign-in logs** > **User sign-ins (interactive)** that the log holds sign-ins.'
                    'Give the account or app that runs Maester the Microsoft Graph permission `AuditLog.Read.All`; the sign-in logs need Microsoft Entra ID P1.'
                    'Run the test again.'
                ))
        }
        if ($legacy.Count -gt 0) {
            # A sign-in after the last change to a policy that blocks its client type may have got past the block; an older one proves nothing.
            $enforced = @($blocking | Where-Object { -not (Get-CAInvProperty $_ 'caiInvPromoted' $false) })
            $typeNames = @{ exchangeActiveSync = 'Exchange ActiveSync'; other = 'other legacy clients' }
            # With more than one policy, a user counts from the first change of a policy that reaches that user.
            $userSince = @{}
            function Get-RowSince($row) {
                $key = "$(Get-LegacyType $row)|$([string](Get-CAInvProperty $row 'userId' ''))"
                if ($userSince.ContainsKey($key)) { $userSince[$key] } else { $states[(Get-LegacyType $row)].Since }
            }
            # A condensed row carries its newest time; with CAInvTimes count only the sign-ins after the change.
            function Measure-After($rows) {
                $n = 0
                foreach ($row in @($rows)) {
                    $since = Get-RowSince $row
                    $times = Get-CAInvProperty $row 'CAInvTimes' $null
                    if ($null -ne $times) { foreach ($ticks in $times) { if ($ticks -gt $since.Ticks) { $n++ } } }
                    elseif (([datetimeoffset]$row.createdDateTime).UtcDateTime -gt $since) { $n += Measure-CAInvSignIn @($row) }
                }
                $n
            }
            function Get-LegacyType($signIn) { if (([string](Get-CAInvProperty $signIn 'clientAppUsed' '')).Trim() -eq 'Exchange ActiveSync') { 'exchangeActiveSync' } else { 'other' } }
            $minimumAge = [timespan]::FromDays(7)
            $states = @{}
            foreach ($type in 'exchangeActiveSync', 'other') {
                $ofType = @($legacy | Where-Object { (Get-LegacyType $_) -eq $type })
                if ($ofType.Count -eq 0) { continue }
                $blockers = @($enforced | Where-Object { $type -in @(Get-CoveredType $_) })
                if ($blockers.Count -eq 0) { $states[$type] = [pscustomobject]@{ State = 'not on'; Since = $null; After = @() }; continue }
                $dated = @($blockers | ForEach-Object { $stamp = Get-CAInvProperty $_ 'modifiedDateTime'; if (-not $stamp) { $stamp = Get-CAInvProperty $_ 'createdDateTime' }; if ($stamp) { [pscustomobject]@{ Policy = $_; Date = ([datetimeoffset]$stamp).UtcDateTime } } } | Sort-Object Date)
                $stamps = @($dated | ForEach-Object Date)
                if ($stamps.Count -eq 0) { $states[$type] = [pscustomobject]@{ State = 'no date'; Since = $null; After = @() }; continue }
                $states[$type] = [pscustomobject]@{ State = ''; Since = $stamps[0]; After = @() }
                if ($dated.Count -gt 1) {
                    $signedIn = @($ofType | ForEach-Object { [string](Get-CAInvProperty $_ 'userId' '') } | Select-Object -Unique)
                    # Also an account that is disabled by now: the block reached it at the time of the sign-in.
                    $signedInUsers = @(Get-CAInvCoverageUser -Id $signedIn -IncludeBlocked)
                    foreach ($item in $dated) {
                        foreach ($id in (Get-CAInvUserCoverage -Policies @($item.Policy) -Users $signedInUsers).FirstCover.Keys) { if (-not $userSince.ContainsKey("$type|$id")) { $userSince["$type|$id"] = $item.Date } }
                    }
                }
                $after = @($ofType | Where-Object { ([datetimeoffset]$_.createdDateTime).UtcDateTime -gt (Get-RowSince $_) })
                # The date to show belongs to the sign-ins that decide.
                $since = if ($after.Count -gt 0) { @($after | ForEach-Object { Get-RowSince $_ } | Sort-Object)[0] } else { @($ofType | ForEach-Object { Get-RowSince $_ } | Sort-Object -Descending)[0] }
                $state = if ($after.Count -gt 0) { 'after' } elseif (([datetime]::UtcNow - $since) -lt $minimumAge) { 'recent' } else { 'before' }
                $states[$type] = [pscustomobject]@{ State = $state; Since = $since; After = $after }
            }
            $rows = @($legacy | Group-Object { [string](Get-CAInvProperty $_ 'clientAppUsed' '') } | Sort-Object { Measure-CAInvSignIn $_.Group } -Descending | ForEach-Object {
                $info = $states[(Get-LegacyType $_.Group[0])]
                $afterRows = @(if ($info.Since) { $_.Group | Where-Object { ([datetimeoffset]$_.createdDateTime).UtcDateTime -gt (Get-RowSince $_) } })
                [pscustomobject]@{ 'Client app' = $_.Name; 'Sign-ins' = Measure-CAInvSignIn $_.Group; 'After the block' = $(if ($info.Since) { Measure-After $afterRows } else { 0 }) }
            })
            $total = "$(Format-CAInvCount (Measure-CAInvSignIn $legacy) 'successful sign-in') came from legacy clients"
            $evidence = @([pscustomobject]@{ policies = $policyEvidence; policyDates = $policyDates; signIns = @(ConvertTo-CAInvSignInEvidence $legacy) })
            function Get-TypeWithState($name) { @($states.Keys | Where-Object { $states[$_].State -eq $name } | Sort-Object) }
            function Format-BlockDate($keys) { (@($keys | ForEach-Object { "$($typeNames[$_]), last change $($states[$_].Since.ToString('yyyy-MM-dd'))" }) -join ', ') }
            $afterTypes = Get-TypeWithState 'after'
            if ($afterTypes.Count -gt 0) {
                $afterCount = 0; foreach ($t in $afterTypes) { $afterCount += Measure-After $states[$t].After }
                # Who signed in after the block: the rows that the verdict counts.
                $late = @($afterTypes | ForEach-Object { $states[$_].After })
                $lateRows = @($late | Group-Object { "$(Get-CAInvProperty $_ 'userPrincipalName' '')$([char]0x1F)$(Get-CAInvProperty $_ 'clientAppUsed' '')$([char]0x1F)$(Get-CAInvProperty $_ 'appDisplayName' '')" } | ForEach-Object {
                    $first = $_.Group[0]
                    $last = @($_.Group | ForEach-Object { ([datetimeoffset]$_.createdDateTime).UtcDateTime } | Sort-Object -Descending)[0]
                    [pscustomobject]@{ User = [string](Get-CAInvProperty $first 'userPrincipalName' ''); 'Client app' = [string](Get-CAInvProperty $first 'clientAppUsed' ''); App = [string](Get-CAInvProperty $first 'appDisplayName' ''); 'Last seen' = $last.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) }
                } | Sort-Object 'Last seen' -Descending)
                $fix = Format-CAInvFix -Goal "stop the legacy sign-ins that get past $(Format-CAInvFixName @($blocking | ForEach-Object displayName))." -Steps @(
                    'Open each policy in **Entra ID** > **Conditional Access** > **Policies** and check whether it excludes a user in the table, directly or through a group or role.'
                    'Move that user or app to modern authentication, then remove the exclusion.'
                    'Use **What If** with the legacy client app to check that the block now applies.'
                ) -WatchOut @(
                    'Old sign-ins stay in the log: this check passes when they fall outside the window.'
                    if ('exchangeActiveSync' -in $afterTypes) { 'Microsoft warns that the sign-in log can be inaccurate for Exchange ActiveSync.' }
                ) -Link $link
                return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $afterCount 'successful sign-in') came from legacy clients after the last change to a policy that blocks them ($(Format-BlockDate $afterTypes)). Check the policy exclusions." -PolicyTable $policyRows -Table $rows -UserTable $lateRows -Expected 'No successful legacy sign-in after the last change to the blocking policy.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence -Fact (Add-CAInvNotReadFact -History $history) -Fix $fix
            }
        if ($nonInteractiveError) { return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary 'The non-interactive sign-in log could not be read, so legacy use after the block is not established.' -Table $policyRows -Fact (Add-CAInvNotReadFact -History $history -Fact ([ordered]@{ 'Read error' = $nonInteractiveError })) -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fix $readFix }
        if ($nonInteractiveEmpty) { return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "The non-interactive log returned no sign-ins for the last $impactDays days, so legacy use after the block is not established." -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fact (Add-CAInvNotReadFact -History $history) -Fix $emptyFix }
            if ($signins.Count -eq 0) { return Complete-CAInvTest @interactiveEmpty -PolicyTable $policyRows -Table $rows }
            if ((Get-TypeWithState 'no date').Count -gt 0) {
                $fix = Format-CAInvFix -Goal 'find out by hand whether these sign-ins came after the block.' -Steps @(
                    'Graph returns no date for the blocking policy. Check in the audit log when the policy was switched on.'
                    'Compare that date with the legacy sign-ins in the sign-in log. Sign-ins after it point at an exclusion in the policy.'
                )
                return Complete-CAInvTest -Skipped -SkipReason 'Date of the block not known' -Summary "$total, but the policy that blocks them has no date, so it is unclear whether they came after the block." -PolicyTable $policyRows -Table $rows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence -Fact (Add-CAInvNotReadFact -History $history) -Fix $fix
            }
            $recent = Get-TypeWithState 'recent'
            if ($recent.Count -gt 0) {
                $latest = @($recent | ForEach-Object { $states[$_].Since } | Sort-Object -Descending)[0]
                return Complete-CAInvTest -Skipped -SkipReason 'Block is too new' -Summary "$total. The policy changed on $($latest.ToString('yyyy-MM-dd')), less than 7 days ago, and all legacy sign-ins are from before it." -PolicyTable $policyRows -Table $rows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence -Fact (Add-CAInvNotReadFact -History $history) -Fix "Nothing to fix yet: run this check again after $($latest.AddDays(7).ToString('yyyy-MM-dd'))."
            }
            if ((Get-TypeWithState 'not on').Count -gt 0) {
                return Complete-CAInvTest -Passed $true -Summary "Policies block legacy authentication for $allUsers. $total, because at least one policy is still in report-only." -PolicyTable $policyRows -Table $rows -Fact (Add-CAInvNotReadFact -History $history -Fact ($passFacts + [ordered]@{ 'Logs read' = $logs })) -Evidence $evidence -Fix 'Nothing to fix.'
            }
            return Complete-CAInvTest -Passed $true -Summary "Policies that are on block legacy authentication for $allUsers. $total, all before the last change to the policy that blocks them." -PolicyTable $policyRows -Table $rows -Fact (Add-CAInvNotReadFact -History $history -Fact ($passFacts + [ordered]@{ 'Last change of the block' = "$(Format-BlockDate @($states.Keys | Sort-Object))."; 'Logs read' = $logs })) -Evidence $evidence -Fix 'Nothing to fix.'
        }
        if ($nonInteractiveError) { return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary 'The non-interactive sign-in log could not be read, so legacy use after the block is not established.' -Table $policyRows -Fact (Add-CAInvNotReadFact -History $history -Fact ([ordered]@{ 'Read error' = $nonInteractiveError })) -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fix $readFix }
        if ($nonInteractiveEmpty) { return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "The non-interactive log returned no sign-ins for the last $impactDays days, so legacy use after the block is not established." -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fact (Add-CAInvNotReadFact -History $history) -Fix $emptyFix }
        if ($signins.Count -eq 0) { return Complete-CAInvTest @interactiveEmpty -Table $policyRows }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $blocking.Count 'policy' 'policies') that $(if ($blocking.Count -eq 1) { 'is' } else { 'are' }) on $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) legacy authentication for all users$(if ($leftOut) { ', apart from the users it leaves out' }). No legacy client signed in successfully." -Table $policyRows -Fact (Add-CAInvNotReadFact -History $history -Fact ($passFacts + [ordered]@{ 'Logs read' = $logs })) -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = $policyEvidence; policyDates = $policyDates; signIns = @() }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy blocking could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvLegacyFix -Message $_.Exception.Message -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'AuditLog.Read.All') }
}
