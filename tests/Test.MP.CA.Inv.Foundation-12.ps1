function Test-MpCAInvFoundation12 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-12',Title='No uncovered app exclusion in a CA policy',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/service-dependencies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Foundation-12'
        $spCache = @{}
        # What a policy asks for, to tell whether another policy asks the same of the excluded app.
        function Get-PolicyDemand($Policy) {
            foreach ($control in @(Get-CAInvPolicyControl -Policy $Policy)) {
                if ($control -eq 'authenticationStrength') { [string](Get-CAInvProperty $Policy 'grantControls.authenticationStrength.id' '') }
                # Two policies with a control that Graph does not name can ask for two different things.
                elseif ($control -eq 'unknownFutureValue') { "not known, in policy $([string](Get-CAInvProperty $Policy 'id' ''))" }
                else { $control }
            }
        }
        # transferMethods is a flags enum: Graph returns one string such as 'deviceCodeFlow,authenticationTransfer'.
        function Get-TransferMethod($Policy) {
            @(@(Get-CAInvProperty $Policy 'conditions.authenticationFlows.transferMethods' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
        }
        # The apps that Microsoft Learn asks to leave out of a policy like this one: next to a block or a managed device the apps that
        # cannot meet it, and for guests the app to request access with. An MFA baseline has no exclusions, so it is judged before this.
        function Get-LearnExclusion($Policy) {
            if (@(Get-CAInvProperty $Policy 'grantControls.builtInControls' @()) | Where-Object { $_ -in 'block', 'compliantDevice', 'domainJoinedDevice' }) { Get-CAInvLearnAppExclusion }
            # Learn asks this for a policy that affects guests: one that includes a kind of guest that it does not exclude again.
            $who = Get-CAInvPolicyIdentity -Policy $Policy
            $guests = @(if ($who.Include.All) { 'internalGuest', 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider' | ForEach-Object { [pscustomobject]@{ Type = $_; Tenants = @() } } } else { $who.Include.Guests })
            if (@($guests | Where-Object { -not (Test-CAInvGuestIncluded -Guest $_ -In $who.Exclude.Guests) }).Count -gt 0) {
                Get-CAInvLearnAppExclusion -Guest | Where-Object { $_ -notin (Get-CAInvLearnAppExclusion) }
            }
        }
        function Test-PolicyWhole($Policy) { (Test-CAInvPolicyModernClients $Policy) -and @(Get-CAInvPolicyNarrowing -Policy $Policy).Count -eq 0 }
        # An authentication strength that is not 'none' also asks for MFA, but MFA never satisfies a demand for a strength.
        function Get-ProvenStrength($Policy) {
            if (@(Get-CAInvPolicyControl -Policy $Policy) -contains 'authenticationStrength') { [string](Get-CAInvProperty $Policy 'grantControls.authenticationStrength.id' '') }
        }
        function Test-InNeed($Value, $Need, $Strength) { $Value -in $Need -or ($Strength -and $Value -eq $Strength -and 'mfa' -in $Need) }
        function Test-SameDemand($Other, $Policy) {
            if (Test-CAInvPolicyBlocks $Other) { return $true }
            $have = @(Get-PolicyDemand $Other)
            $need = @(Get-PolicyDemand $Policy)
            $strength = Get-ProvenStrength $Other
            # With OR one control is enough, so only the same or a smaller choice asks at least as much. An operator that is not known is read as OR.
            if ([string](Get-CAInvProperty $Other 'grantControls.operator' '') -ne 'AND' -and $have.Count -gt 1) {
                return [string](Get-CAInvProperty $Policy 'grantControls.operator' 'AND') -eq 'OR' -and @($have | Where-Object { -not (Test-InNeed $_ $need $strength) }).Count -eq 0
            }
            if ([string](Get-CAInvProperty $Policy 'grantControls.operator' 'AND') -eq 'OR') { return @($have | Where-Object { Test-InNeed $_ $need $strength }).Count -gt 0 }
            @($need | Where-Object { $_ -notin $have -and -not ($_ -eq 'mfa' -and $strength) }).Count -eq 0
        }
        $notKnown = 'Not known: whom a policy applies to could not be read (its user conditions, a role definition or the accounts of agents)'
        # Keywords Conditional Access accepts in place of an appId; only a GUID goes to the appId filter.
        # The id of the Windows Azure Service Management API stands for a group of apps too.
        $keywords = @{}
        foreach ($id in @(Get-CAInvApplicationGroupId)) { $keywords[$id] = [string](Read-CAInvApplicationGroup)[$id].name }
        function Get-AppName([string] $AppKey) {
            if ($keywords.ContainsKey($AppKey)) { return $keywords[$AppKey] }
            if ($AppKey -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return $AppKey }
            if (-not $spCache.ContainsKey($AppKey)) {
                $spCache[$AppKey] = ''
                # Only the name comes from this read; without it the result shows the appId.
                try { $spCache[$AppKey] = [string](@(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$AppKey'&`$select=id,appId,displayName" -ApiVersion v1.0).displayName -join ', ') }
                catch { if (-not (Test-CAInvReadError $_)) { throw }; Write-Verbose "Application name lookup for $AppKey failed: $($_.Exception.Message)" }
            }
            $spCache[$AppKey]
        }
        # What each policy says about apps, for the cover of every exclusion.
        $map = @(ConvertTo-CAInvApplicationMap -Policies $policies)
        # Only a policy that is on, without a condition that narrows it, can cover an exclusion.
        $whole = @($map | Where-Object { (Test-CAInvPolicyEnabled $_.Policy) -and (Test-PolicyWhole $_.Policy) })
        $exclusions = @(foreach ($policy in $policies) {
            $ownExcluded = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ })
            $targets = @(foreach ($appId in $ownExcluded) { [pscustomobject]@{ Key = [string]$appId; Filter = $false } })
            if (Test-CAInvPolicyFiltersAppsOut $policy) { $targets += [pscustomobject]@{ Key = "filter: $([string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.rule' ''))"; Filter = $true } }
            if ($targets.Count -eq 0) { continue }
            $baseline = (Test-CAInvPolicyRequiresMfa $policy) -and 'All' -in @(Get-CAInvProperty $policy 'conditions.users.includeUsers' @()) -and
                'All' -in @(Get-CAInvProperty $policy 'conditions.applications.includeApplications' @()) -and (Test-PolicyWhole $policy)
            # A policy for workload or agent identities includes no users, but it does apply.
            $nobody = if ((Get-CAInvPolicyIdentity -Policy $policy).Workload) { 'No' } else { Get-CAInvPolicyReachesNobody -Policy $policy }
            $learnExclusions = @(Get-LearnExclusion $policy)
            # Why no exclusion of this policy needs another policy.
            $settled = if (-not (Test-CAInvPolicyEnabled $policy)) { 'Not counted: the policy is not on' }
                elseif (@(Get-PolicyDemand $policy).Count -eq 0) { 'Not counted: the policy only sets session controls' }
                elseif ($nobody -eq 'Yes') { 'Not counted: the policy applies to nobody' }
                elseif ((Test-CAInvPolicyBlocks $policy) -and (Test-PolicyWhole $policy)) { "By design: the policy blocks $(if ('All' -in @(Get-CAInvProperty $policy 'conditions.applications.includeApplications' @())) { 'every app' } else { 'the apps it names' }) except the ones it allows" }
            # The policies that ask at least as much of the same users, whatever their apps are. Same is Unknown when their users could not be read.
            $others = @(if (-not $settled) {
                foreach ($entry in $whole) {
                    $other = $entry.Policy
                    if ($other.id -eq $policy.id -or -not (Test-SameDemand $other $policy)) { continue }
                    $same = Test-CAInvPolicyCoversIdentity -Other $other -Policy $policy
                    if ($same -eq 'No') { continue }
                    # All: for every app, without a name or a filter that leaves apps out. Rule: its application filter, as the key of a target.
                    [pscustomobject]@{ Entry = $entry; Policy = $other; Same = $same; Rule = "filter: $([string](Get-CAInvProperty $other 'conditions.applications.applicationFilter.rule' ''))"; All =$entry.Include.Contains('All') -and $entry.Exclude.Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $other) }
                }
            })
            $sameUsers = @{}
            foreach ($other in $others) { $sameUsers[[string]$other.Policy.id] = $other.Same }
            $wholeBaseline = @(if ($baseline) { $others | Where-Object { $_.All -and (Test-CAInvPolicyRequiresMfa $_.Policy) } | Sort-Object { $_.Same -ne 'Yes' } -Stable })
            # Next to another complete MFA baseline for the same users this policy only adds to it, so its exclusions are judged like those of any policy.
            $mfaElsewhere = @(if ($baseline -and $wholeBaseline.Count -eq 0) {
                foreach ($entry in $whole) {
                    if ($entry.Policy.id -eq $policy.id -or -not ((Test-CAInvPolicyRequiresMfa $entry.Policy) -or (Test-CAInvPolicyBlocks $entry.Policy))) { continue }
                    if ($entry.Include.Contains('All') -and $entry.Exclude.Count -eq 0 -and -not (Test-CAInvPolicyFiltersAppsOut $entry.Policy)) { Test-CAInvPolicyCoversIdentity -Other $entry.Policy -Policy $policy }
                }
            })
            if ($mfaElsewhere -contains 'Yes') { $baseline = $false }
            foreach ($target in $targets) {
                $appKey = $target.Key
                $name = if ($target.Filter) { "Apps that match the filter: $($appKey -replace '^filter: ', '')" } else { Get-AppName $appKey }
                $isGroup = $keywords.ContainsKey($appKey)
                $gap = $false
                $unread = $false
                $maybe = @()
                $judgement = if ($settled) { $settled }
                    elseif ((Test-CAInvPolicyBlocks $policy) -and (Get-TransferMethod $policy) -contains 'deviceCodeFlow' -and $appKey -eq '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9') { 'By design: Microsoft Learn asks for this exclusion when device code flow is blocked' }
                    elseif ($wholeBaseline.Count -gt 0 -and $wholeBaseline[0].Same -eq 'Yes') { "Covered: $($wholeBaseline[0].Policy.displayName) is an MFA baseline for all users without app exclusions" }
                    elseif ($wholeBaseline.Count -gt 0) { $unread = $true; $notKnown }
                    elseif ($baseline -and $mfaElsewhere -contains 'Unknown') { $unread = $true; $notKnown }
                    elseif ($baseline) { $gap = $true; 'Gap: the MFA baseline for all users must apply to every app' }
                    elseif ($appKey -in $learnExclusions) { 'By design: Microsoft Learn asks to leave this app out of a policy like this one' }
                    elseif ($accepted.Names.Contains($appKey) -or ($name -and $accepted.Names.Contains($name))) { 'Accepted in CAInventory.AcceptedFindings' }
                if (-not $judgement) {
                    # A policy that shows by itself that it holds the app settles it, without a question to What If.
                    $sure = @($others | Where-Object Same -eq 'Yes' | Where-Object {
                            # A policy for only the apps that the same filter matches holds them too.
                            if ($target.Filter) { $_.All -or ($_.Rule -ceq $appKey -and $_.Entry.Mode -eq 'include' -and $_.Entry.Exclude.Count -eq 0) }
                            elseif ($isGroup) { (Test-CAInvPolicyHoldsGroup -Entry $_.Entry -Group $appKey -Allow $ownExcluded -Certain) -eq 'Yes' }
                            else { (Get-CAInvApplicationState -Entry $_.Entry -Application $appKey -Certain) -eq 'In' }
                        } | Select-Object -First 1)
                    $readings = @(if ($sure.Count -gt 0) { [pscustomobject]@{ Group = ''; Policies = @($sure[0].Policy) } }
                        elseif ($target.Filter) {
                            # Whether the filter of another rule holds these apps is not known.
                            $filtered = @($others | Where-Object { $_.Entry.Mode -and $_.Rule -cne $appKey -and $_.Entry.Exclude.Count -eq 0 -and ($_.Entry.Mode -eq 'include' -or $_.Entry.Include.Contains('All')) } | ForEach-Object Policy)
                            [pscustomobject]@{ Group = ''; Policies = @($others | Where-Object All | ForEach-Object Policy) }
                            if ($filtered.Count -gt 0) { [pscustomobject]@{ Group = ''; Policies = $filtered; Filter = $filtered } }
                        }
                        elseif ($isGroup) {
                            # A group is judged as a whole: a policy that may leave out one of its apps is in only one of the two readings.
                            $holds = @($others | ForEach-Object { [pscustomobject]@{ Policy = $_.Policy; Holds = Test-CAInvPolicyHoldsGroup -Entry $_.Entry -Group $appKey -Allow $ownExcluded -Map $map } })
                            [pscustomobject]@{ Group = ''; Policies = @($holds | Where-Object Holds -eq 'Yes' | ForEach-Object Policy) }
                            [pscustomobject]@{ Group = $appKey; Policies = @($holds | Where-Object Holds -ne 'No' | ForEach-Object Policy) }
                        }
                        # The policies that hold the app, once for each group of apps that it may be part of (Get-CAInvApplicationReading).
                        elseif ($others.Count -gt 0) { Get-CAInvApplicationReading -Application $appKey -Map @($others.Entry) })
                    $cover = @(foreach ($reading in $readings) {
                        $said = @($reading.Policies | ForEach-Object { $sameUsers[[string]$_.id] })
                        if ($said -contains 'Yes') { 'Yes' } elseif ($said -contains 'Unknown') { 'Unknown' } else { 'No' }
                    })
                    $covering = @($readings | ForEach-Object Policies | Where-Object { $sameUsers[[string]$_.id] -eq 'Yes' })
                    $coverDoubt = $cover -contains 'Unknown'
                    # What the answer depends on: only the groups that make a difference, and the policies of which only the application filter decides.
                    $perPlace = [ordered]@{}
                    for ($n = 0; $n -lt $readings.Count; $n++) { $perPlace[[string]$readings[$n].Group] = "$($perPlace[[string]$readings[$n].Group]) $($cover[$n])" }
                    $groupNames = @($perPlace.Keys | Where-Object { $_ -and $perPlace[$_] -ne $perPlace[''] } | ForEach-Object { $keywords[$_] }) -join ' or '
                    $filterNames = @($readings | ForEach-Object { Get-CAInvProperty $_ 'Filter' @() } | Where-Object { $sameUsers[[string]$_.id] -eq 'Yes' } | ForEach-Object { "'$($_.displayName)'" } | Select-Object -Unique) -join ', '
                    $dependsOn = @($(if ($groupNames) { "whether it is part of $groupNames" }), $(if ($filterNames) { "the application filter of $filterNames" }) | Where-Object { $_ }) -join ' and on '
                    # One policy that holds the app in every reading, or else each policy that holds it in one of them.
                    $always = @($covering | Where-Object { $one = $_; @($readings | Where-Object { $_.Policies -notcontains $one }).Count -eq 0 } | Select-Object -First 1)
                    $by = @($(if ($always.Count -gt 0) { $always } else { $covering }) | ForEach-Object { [string]$_.displayName } | Select-Object -Unique) -join ' or '
                    $judgement = if ($cover.Count -gt 0 -and @($cover | Where-Object { $_ -ne 'Yes' }).Count -eq 0) { "Covered: $by asks the same for $(if ($isGroup) { 'these apps' } else { 'this app' })" }
                        elseif ($coverDoubt -or $nobody -eq 'Unknown') { $unread = $true; $notKnown }
                        elseif ($covering.Count -gt 0) {
                            $unread = $true
                            # The apps of which nothing says whether they are part of a group: this one, or for a group the ones that the other policy leaves out.
                            $maybe = @($(if ($isGroup) { @(Get-CAInvProperty $covering[0] 'conditions.applications.excludeApplications' @() | Where-Object { $_ -and $_ -notin $ownExcluded -and @(Get-CAInvApplicationPlace -Application $_ -Map $map) -contains $appKey }) } else { $appKey }) |
                                    ForEach-Object { $found = Get-AppName $_; if ($found) { $found } else { $_ } })
                            "Not known: $($covering[0].displayName) asks the same, $(if (-not $isGroup) { "and whether that is also for this app depends on $dependsOn" } elseif ($maybe.Count -gt 0) { "but leaves out $($maybe -join ' and '), which may be part of $name" } else { 'but its application filter decides whether it holds every one of these apps' })"
                        }
                        else { $gap = $true; "Gap: no other policy asks the same for $(if ($isGroup) { 'every one of these apps' } else { 'this app' })" }
                }
                [pscustomobject]@{ Policy=$policy.displayName; PolicyId=$policy.id; State=$policy.state; Promoted=[bool](Get-CAInvProperty $policy 'caiInvPromoted' $false); AppId=$appKey; Application=$name; Gap=$gap; Unread=$unread; NotKnownOf=$maybe; Judgement=$judgement }
            }
        })
        $facts = [ordered]@{}
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        if ($exclusions.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No policy excludes an application, so there is no exclusion to judge.' -Fact $facts -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix: no policy leaves an application out.' }
        $rows = @($exclusions | Sort-Object @{ Expression = { -not $_.Gap } }, Application, Policy | ForEach-Object {
            [pscustomobject]@{
                Application = if ($_.Application) { $_.Application } else { "Name not found ($($_.AppId))" }
                'Excluded from policy' = $_.Policy
                State = (Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $_.Policy; state = $_.State; caiInvPromoted = $_.Promoted })).State
                Judgement = $_.Judgement
            }
        })
        $gaps = @($exclusions | Where-Object Gap)
        if ($gaps.Count -gt 0) {
            $affected = @($policies | Where-Object { $_.id -in @($gaps.PolicyId) })
            $appCount = @($gaps.AppId | Select-Object -Unique).Count
            function Get-GapName($Gap) { if ($Gap.Application) { $Gap.Application } else { $Gap.AppId } }
            $baselineGaps = @($gaps | Where-Object { $_.Judgement -like 'Gap: the MFA baseline*' })
            $otherGaps = @($gaps | Where-Object { $_.Judgement -notlike 'Gap: the MFA baseline*' })
            $steps = @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                if ($baselineGaps.Count -gt 0) {
                    "In the MFA baseline $(Format-CAInvFixName @($baselineGaps.Policy)), remove $(Format-CAInvFixName @($baselineGaps | ForEach-Object { Get-GapName $_ })) under **Target resources** > **Exclude**."
                }
                if ($otherGaps.Count -gt 0) {
                    "In $(Format-CAInvFixName @($otherGaps.Policy)), remove $(Format-CAInvFixName @($otherGaps | ForEach-Object { Get-GapName $_ })) under **Target resources** > **Exclude** if the exclusion is not needed."
                    'If the app cannot meet the requirement, create a second policy for that app and the same users that asks at least as much.'
                    # A name with '=' or a backtick would break the entry, so the id stands in for it.
                    $entries = @($otherGaps | ForEach-Object { if ($_.Application -and $_.Application -notmatch '[=`]') { $_.Application } else { $_.AppId } } | Select-Object -Unique)
                    "Kept on purpose? Add $(@($entries | Select-Object -First 3 | ForEach-Object { '`MP.CA.Inv.Foundation-12|{0}=yyyy-MM-dd`' -f $_ }) -join ', ')$(if ($entries.Count -gt 3) { ', and one such entry for each other app,' }) to ``CAInventory.AcceptedFindings``. An entry is valid for 365 days."
                }
            )
            $watch = @(
                'An app is often excluded because sign-ins failed. Before you remove the exclusion, test a copy of the policy without it in **Report-only** and check **Policy impact**.'
                if ($baselineGaps.Count -gt 0) { 'An exclusion in the MFA baseline cannot be accepted. The only other way is another policy that is a complete baseline: all users, all resources, no app exclusion, no condition.' }
            )
            $fix = Format-CAInvFix -Goal 'no application skips a requirement.' -Steps $steps -WatchOut $watch -Link ([ordered]@{ 'Conditional Access service dependencies' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/service-dependencies' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $affected.Count 'policy' 'policies') that $(if ($affected.Count -eq 1) { 'is' } else { 'are' }) on $(if ($affected.Count -eq 1) { 'excludes' } else { 'exclude' }) $(Format-CAInvCount $appCount 'application') that no other policy covers." -Table $rows -Fact $facts -Expected 'No MFA baseline for all users excludes an app (Microsoft Learn; CIS 5.2.2.2). Every other excluded app is covered by another policy that asks at least as much.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence ([pscustomobject]@{ exclusions = $exclusions; policies = @(Get-CAInvPolicyEvidence $affected) }) -Fix $fix
        }
        $inGroup = @($exclusions | Where-Object { $_.Unread -and $_.Judgement -ne $notKnown })
        if ($inGroup.Count -gt 0) {
            $names = @($inGroup | ForEach-Object { if (@($_.NotKnownOf).Count -gt 0) { $_.NotKnownOf } else { $_.Application } } | Select-Object -Unique)
            $facts['What If'] = Get-CAInvWhatIfNote
            $fix = Format-CAInvFix -Goal "find out whether a policy that asks at least as much is for $(Format-CAInvFixName $names)." -Steps @(
                "Go to **Entra ID** > **Conditional Access** > **Policies** > **What If**. Choose a user, one app, a device platform and **Browser**, and select **What If**. The app: $(Format-CAInvFixName $names). What If does not take a group of apps or a filter: then choose each app that is in it."
                'A policy that the table names is under **Policies that will apply**: the app is covered. Otherwise add a policy for the app that asks at least as much.'
                if ($facts['What If']) { 'The pack asks What If too. The line **What If** says why it got no answer; solve that and run the check again.' }
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: whether another policy covers $(Format-CAInvCount $inGroup.Count 'app exclusion') depends on which apps are part of a group or match an application filter." -Table $rows -Fact $facts -Evidence ([pscustomobject]@{ exclusions = $exclusions; policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix $fix
        }
        if (@($exclusions | Where-Object Unread).Count -gt 0) { throw 'Whom a policy applies to could not be read (its user conditions, a role definition or the accounts of agents), so it is not known whether each excluded app is covered.' }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $exclusions.Count 'app exclusion') $(if ($exclusions.Count -eq 1) { 'exists' } else { 'exist' }), and none of them is a gap." -Table $rows -Fact $facts -Evidence ([pscustomobject]@{ exclusions = $exclusions; policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Application exclusion data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Application.Read.All', 'RoleManagement.Read.Directory') }
}
