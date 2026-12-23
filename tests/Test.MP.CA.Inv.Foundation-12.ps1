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
            $strength = [string](Get-CAInvProperty $Policy 'grantControls.authenticationStrength.id' '')
            @(Get-CAInvProperty $Policy 'grantControls.builtInControls' @()) + @(Get-CAInvProperty $Policy 'grantControls.termsOfUse' @()) +
                @(Get-CAInvProperty $Policy 'grantControls.customAuthenticationFactors' @()) + @(if ($strength) { $strength }) | Where-Object { $_ }
        }
        # transferMethods is a flags enum: Graph returns one string such as 'deviceCodeFlow,authenticationTransfer'.
        function Get-TransferMethod($Policy) {
            @(@(Get-CAInvProperty $Policy 'conditions.authenticationFlows.transferMethods' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
        }
        function Test-PolicyWhole($Policy) { (Test-CAInvPolicyModernClients $Policy) -and @(Get-CAInvPolicyNarrowing -Policy $Policy).Count -eq 0 }
        # An authentication strength that is not 'none' also asks for MFA, but MFA never satisfies a demand for a strength.
        function Get-ProvenStrength($Policy) {
            $id = [string](Get-CAInvProperty $Policy 'grantControls.authenticationStrength.id' '')
            if ($id -and [string](Get-CAInvProperty $Policy 'grantControls.authenticationStrength.requirementsSatisfied' '') -ne 'none') { $id }
        }
        function Test-InNeed($Value, $Need, $Strength) { $Value -in $Need -or ($Strength -and $Value -eq $Strength -and 'mfa' -in $Need) }
        function Test-SameDemand($Other, $Policy) {
            if (Test-CAInvPolicyBlocks $Other) { return $true }
            $have = @(Get-PolicyDemand $Other)
            $need = @(Get-PolicyDemand $Policy)
            $strength = Get-ProvenStrength $Other
            # With OR one control is enough, so only the same or a smaller choice asks at least as much.
            if ([string](Get-CAInvProperty $Other 'grantControls.operator' 'AND') -eq 'OR' -and $have.Count -gt 1) {
                return [string](Get-CAInvProperty $Policy 'grantControls.operator' 'AND') -eq 'OR' -and @($have | Where-Object { -not (Test-InNeed $_ $need $strength) }).Count -eq 0
            }
            if ([string](Get-CAInvProperty $Policy 'grantControls.operator' 'AND') -eq 'OR') { return @($have | Where-Object { Test-InNeed $_ $need $strength }).Count -gt 0 }
            @($need | Where-Object { $_ -notin $have -and -not ($_ -eq 'mfa' -and $strength) }).Count -eq 0
        }
        $notKnown = 'Not known: whom a policy applies to could not be read (its user conditions, a role definition or the accounts of agents)'
        # Keywords Conditional Access accepts in place of an appId; only a GUID goes to the appId filter.
        $keywords = @{ Office365 = 'Office 365'; MicrosoftAdminPortals = 'Microsoft Admin Portals' }
        $exclusions = @(foreach ($policy in $policies) {
            $ownExcluded = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ })
            $filterMode = [string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.mode' '')
            $targets = @(foreach ($appId in $ownExcluded) { [pscustomobject]@{ Key = [string]$appId; Filter = $false } })
            if ($filterMode -eq 'exclude') { $targets += [pscustomobject]@{ Key = "filter: $([string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.rule' ''))"; Filter = $true } }
            foreach ($target in $targets) {
                $appKey = $target.Key
                if ($target.Filter) { $name = "Apps that match the filter: $($appKey -replace '^filter: ', '')" }
                elseif ($keywords.ContainsKey($appKey)) { $name = $keywords[$appKey] }
                elseif ($appKey -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $name = $appKey }
                else {
                    if (-not $spCache.ContainsKey($appKey)) {
                        $spCache[$appKey] = ''
                        # Only the name comes from this read; without it the result shows the appId.
                        try { $spCache[$appKey] = [string](@(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$appKey'&`$select=id,appId,displayName" -ApiVersion v1.0).displayName -join ', ') }
                        catch { if (-not (Test-CAInvReadError $_)) { throw }; Write-Verbose "Application name lookup for $appKey failed: $($_.Exception.Message)" }
                    }
                    $name = $spCache[$appKey]
                }
                $baseline = (Test-CAInvPolicyRequiresMfa $policy) -and 'All' -in @(Get-CAInvProperty $policy 'conditions.users.includeUsers' @()) -and
                    'All' -in @(Get-CAInvProperty $policy 'conditions.applications.includeApplications' @()) -and (Test-PolicyWhole $policy)
                # A policy for workload or agent identities includes no users, but it does apply.
                $nobody = if ((Get-CAInvPolicyIdentity -Policy $policy).Workload) { 'No' } else { Get-CAInvPolicyReachesNobody -Policy $policy }
                $asking = @($policies | Where-Object {
                    $otherExcluded = @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @() | Where-Object { $_ })
                    $covers = if ($target.Filter) { 'All' -in @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @()) -and $otherExcluded.Count -eq 0 }
                        else { (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $appKey) -and ($appKey -notin $keywords.Keys -or @($otherExcluded | Where-Object { $_ -notin $ownExcluded }).Count -eq 0) }
                    $_.id -ne $policy.id -and (Test-CAInvPolicyEnabled $_) -and (Test-PolicyWhole $_) -and -not (Get-CAInvProperty $_ 'conditions.applications.applicationFilter.mode') -and
                        $covers -and (Test-SameDemand $_ $policy)
                } | ForEach-Object { [pscustomobject]@{ Policy = $_; Same = Test-CAInvPolicyCoversIdentity -Other $_ -Policy $policy } })
                $covering = @($asking | Where-Object Same -eq 'Yes' | ForEach-Object Policy)
                $coverDoubt = @($asking | Where-Object Same -eq 'Unknown').Count -gt 0
                $askingWhole = if ($baseline) { @($policies | Where-Object {
                    $_.id -ne $policy.id -and (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyRequiresMfa $_) -and
                        'All' -in @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @()) -and
                        @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @() | Where-Object { $_ }).Count -eq 0 -and
                        -not (Get-CAInvProperty $_ 'conditions.applications.applicationFilter.mode') -and (Test-PolicyWhole $_) -and
                        (Test-SameDemand $_ $policy)
                } | ForEach-Object { [pscustomobject]@{ Policy = $_; Same = Test-CAInvPolicyCoversIdentity -Other $_ -Policy $policy } }) } else { @() }
                $wholeBaseline = @($askingWhole | Where-Object Same -eq 'Yes' | ForEach-Object Policy)
                $gap = $false
                $unread = $false
                $judgement = if (-not (Test-CAInvPolicyEnabled $policy)) { 'Not counted: the policy is not on' }
                    elseif (@(Get-PolicyDemand $policy).Count -eq 0) { 'Not counted: the policy only sets session controls' }
                    elseif ($nobody -eq 'Yes') { 'Not counted: the policy applies to nobody' }
                    elseif ((Test-CAInvPolicyBlocks $policy) -and (Test-PolicyWhole $policy)) { 'By design: the policy blocks every app except the ones it allows' }
                    elseif ((Test-CAInvPolicyBlocks $policy) -and (Get-TransferMethod $policy) -contains 'deviceCodeFlow' -and $appKey -eq '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9') { 'By design: Microsoft Learn asks for this exclusion when device code flow is blocked' }
                    elseif ($wholeBaseline.Count -gt 0) { "Covered: $($wholeBaseline[0].displayName) is an MFA baseline for all users without app exclusions" }
                    elseif ($baseline -and @($askingWhole | Where-Object Same -eq 'Unknown').Count -gt 0) { $unread = $true; $notKnown }
                    elseif ($baseline) { $gap = $true; 'Gap: the MFA baseline for all users must apply to every app' }
                    elseif ($accepted.Names.Contains($appKey) -or ($name -and $accepted.Names.Contains($name))) { 'Accepted in CAInventory.AcceptedFindings' }
                    elseif ($covering.Count -gt 0) { "Covered: $($covering[0].displayName) asks the same for this app" }
                    elseif ($coverDoubt -or $nobody -eq 'Unknown') { $unread = $true; $notKnown }
                    else { $gap = $true; 'Gap: no other policy asks the same for this app' }
                [pscustomobject]@{ Policy=$policy.displayName; PolicyId=$policy.id; State=$policy.state; Promoted=[bool](Get-CAInvProperty $policy 'caiInvPromoted' $false); AppId=$appKey; Application=$name; Gap=$gap; Unread=$unread; Judgement=$judgement }
            }
        })
        $facts = [ordered]@{}
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        if ($exclusions.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'No policy excludes an application.' -Fact $facts -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix.' }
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
        if (@($exclusions | Where-Object Unread).Count -gt 0) { throw 'Whom a policy applies to could not be read (its user conditions, a role definition or the accounts of agents), so it is not known whether each excluded app is covered.' }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $exclusions.Count 'app exclusion') $(if ($exclusions.Count -eq 1) { 'exists' } else { 'exist' }), and none of them is a gap." -Table $rows -Fact $facts -Evidence ([pscustomobject]@{ exclusions = $exclusions; policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Application exclusion data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Application.Read.All', 'RoleManagement.Read.Directory') }
}
