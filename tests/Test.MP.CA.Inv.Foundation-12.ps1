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
            @(Get-CAInvProperty $Policy 'grantControls.builtInControls' @()) + @(Get-CAInvProperty $Policy 'grantControls.termsOfUse' @()) + @(if ($strength) { $strength }) | Where-Object { $_ }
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
        # Set when only a role definition that could not be read keeps another policy from covering the app.
        $roleDoubt = @{ Hit = $false }
        function Test-SameIdentity($Other, $Policy) {
            # The workload and agent identities of the policy must all be in the other policy; without any, both are for users.
            $wide = Get-CAInvProperty $Other 'conditions.clientApplications' $null
            $own = Get-CAInvProperty $Policy 'conditions.clientApplications' $null
            if (-not $wide -or -not $own) { return -not $wide -and -not $own }
            foreach ($kind in @{ Name = 'ServicePrincipals'; All = 'ServicePrincipalsInMyTenant'; Filter = 'servicePrincipalFilter' }, @{ Name = 'AgentIdServicePrincipals'; All = 'All'; Filter = 'agentIdServicePrincipalFilter' }) {
                $wideFilter, $ownFilter = @($wide, $own | ForEach-Object { ConvertTo-Json -InputObject (Get-CAInvProperty $_ $kind.Filter $null) -Depth 5 -Compress })
                $wideIds = @(Get-CAInvProperty $wide "include$($kind.Name)" @() | Where-Object { $_ })
                $ownIds = @(Get-CAInvProperty $own "include$($kind.Name)" @() | Where-Object { $_ })
                if ($ownIds.Count -eq 0 -and $ownFilter -eq 'null') { continue }
                if ($wideFilter -ne 'null' -and $wideFilter -ne $ownFilter) { return $false }
                if ($kind.All -notin $wideIds -and (@($ownIds | Where-Object { $_ -notin $wideIds }).Count -gt 0 -or $wideFilter -ne $ownFilter)) { return $false }
                $ownOut = @(Get-CAInvProperty $own "exclude$($kind.Name)" @())
                if (@(Get-CAInvProperty $wide "exclude$($kind.Name)" @() | Where-Object { $_ -and $_ -notin $ownOut }).Count -gt 0) { return $false }
            }
            $true
        }
        function Test-SameUsers($Other, $Policy) {
            # The other policy must reach everyone the excluding policy reaches: all users or the same scope, and no exclusion of its own.
            # A policy for workload or agent identities and one for users never reach the same identities.
            if (-not (Test-SameIdentity $Other $Policy)) { return $false }
            # All users does not include the user accounts of agents (Microsoft Learn).
            if ('AllAgentIdUsers' -in @(Get-CAInvProperty $Policy 'conditions.users.includeUsers' @()) -and 'AllAgentIdUsers' -notin @(Get-CAInvProperty $Other 'conditions.users.includeUsers' @())) { return $false }
            # A custom role in a policy includes and excludes nobody (Microsoft Learn), so it makes no difference.
            $kinds = [System.Collections.Generic.List[string]]::new()
            foreach ($field in 'excludeUsers', 'excludeGroups', 'excludeRoles') {
                $own = @(Get-CAInvProperty $Policy "conditions.users.$field" @())
                $extra = @(Get-CAInvProperty $Other "conditions.users.$field" @() | Where-Object { $_ -and $_ -notin $own })
                if ($field -eq 'excludeRoles') { foreach ($role in $extra) { $kinds.Add((Get-CAInvPolicyRoleKind -RoleId ([string]$role))) } }
                elseif ($extra.Count -gt 0) { return $false }
            }
            if ($kinds -contains 'BuiltIn') { return $false }
            if (Get-CAInvProperty $Other 'conditions.users.excludeGuestsOrExternalUsers') { return $false }
            if ('All' -notin @(Get-CAInvProperty $Other 'conditions.users.includeUsers' @())) {
                if (Get-CAInvProperty $Policy 'conditions.users.includeGuestsOrExternalUsers') { return $false }
                foreach ($field in 'includeUsers', 'includeGroups', 'includeRoles') {
                    $reach = @(Get-CAInvProperty $Other "conditions.users.$field" @())
                    $missing = @(Get-CAInvProperty $Policy "conditions.users.$field" @() | Where-Object { $_ -and $_ -ne 'None' -and $_ -notin $reach })
                    if ($field -eq 'includeRoles') { foreach ($role in $missing) { $kinds.Add((Get-CAInvPolicyRoleKind -RoleId ([string]$role))) } }
                    elseif ($missing.Count -gt 0) { return $false }
                }
            }
            if ($kinds -contains 'BuiltIn') { return $false }
            if ($kinds -contains 'Unknown') { $roleDoubt.Hit = $true; return $false }
            $true
        }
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
                $roleDoubt.Hit = $false
                # A policy for workload or agent identities includes no users, but it does apply.
                $nobody = if (Get-CAInvProperty $policy 'conditions.clientApplications') { 'No' } else { Get-CAInvPolicyReachesNobody -Policy $policy }
                $covering = @($policies | Where-Object {
                    $otherExcluded = @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @() | Where-Object { $_ })
                    $covers = if ($target.Filter) { 'All' -in @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @()) -and $otherExcluded.Count -eq 0 }
                        else { (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $appKey) -and ($appKey -notin $keywords.Keys -or @($otherExcluded | Where-Object { $_ -notin $ownExcluded }).Count -eq 0) }
                    $_.id -ne $policy.id -and (Test-CAInvPolicyEnabled $_) -and (Test-PolicyWhole $_) -and -not (Get-CAInvProperty $_ 'conditions.applications.applicationFilter.mode') -and
                        $covers -and (Test-SameDemand $_ $policy) -and (Test-SameUsers $_ $policy)
                })
                $coverDoubt = $roleDoubt.Hit
                $roleDoubt.Hit = $false
                $wholeBaseline = if ($baseline) { @($policies | Where-Object {
                    $_.id -ne $policy.id -and (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyRequiresMfa $_) -and
                        'All' -in @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -and
                        'All' -in @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @()) -and
                        @(Get-CAInvProperty $_ 'conditions.applications.excludeApplications' @() | Where-Object { $_ }).Count -eq 0 -and
                        -not (Get-CAInvProperty $_ 'conditions.applications.applicationFilter.mode') -and (Test-PolicyWhole $_) -and
                        (Test-SameDemand $_ $policy) -and (Test-SameUsers $_ $policy)
                }) } else { @() }
                $gap = $false
                $unread = $false
                $judgement = if (-not (Test-CAInvPolicyEnabled $policy)) { 'Not counted: the policy is not on' }
                    elseif (@(Get-PolicyDemand $policy).Count -eq 0) { 'Not counted: the policy only sets session controls' }
                    elseif ($nobody -eq 'Yes') { 'Not counted: the policy applies to nobody' }
                    elseif ((Test-CAInvPolicyBlocks $policy) -and (Test-PolicyWhole $policy)) { 'By design: the policy blocks every app except the ones it allows' }
                    elseif ((Test-CAInvPolicyBlocks $policy) -and (Get-TransferMethod $policy) -contains 'deviceCodeFlow' -and $appKey -eq '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9') { 'By design: Microsoft Learn asks for this exclusion when device code flow is blocked' }
                    elseif ($wholeBaseline.Count -gt 0) { "Covered: $($wholeBaseline[0].displayName) is an MFA baseline for all users without app exclusions" }
                    elseif ($baseline -and $roleDoubt.Hit) { $unread = $true; 'Not known: the definition of a role in a policy could not be read' }
                    elseif ($baseline) { $gap = $true; 'Gap: the MFA baseline for all users must apply to every app' }
                    elseif ($accepted.Names.Contains($appKey) -or ($name -and $accepted.Names.Contains($name))) { 'Accepted in CAInventory.AcceptedFindings' }
                    elseif ($covering.Count -gt 0) { "Covered: $($covering[0].displayName) asks the same for this app" }
                    elseif ($coverDoubt -or $nobody -eq 'Unknown') { $unread = $true; 'Not known: a role definition could not be read, or Graph did not return the user conditions of the policy' }
                    else { $gap = $true; 'Gap: no other policy asks the same for this app' }
                [pscustomobject]@{ Policy=$policy.displayName; PolicyId=$policy.id; State=$policy.state; Promoted=[bool](Get-CAInvProperty $policy 'caiInvPromoted' $false); AppId=$appKey; Application=$name; Gap=$gap; Unread=$unread; Judgement=$judgement }
            }
        })
        if ($exclusions.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary "No policy excludes an application.$($accepted.Note)" }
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
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $affected.Count 'policy' 'policies') that $(if ($affected.Count -eq 1) { 'is' } else { 'are' }) on $(if ($affected.Count -eq 1) { 'excludes' } else { 'exclude' }) $(Format-CAInvCount $appCount 'application') without another policy that asks the same, so sign-ins to $(if ($appCount -eq 1) { 'it' } else { 'them' }) skip that requirement.$($accepted.Note)" -Table $rows -Expected "No MFA baseline for all users excludes an app unless another policy is itself a complete baseline (Microsoft Learn: a baseline MFA policy targeting all users and all resources without any app exclusions; CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.2), and every other excluded app is covered by another policy. To accept an exclusion outside the MFA baseline that you made on purpose, add 'MP.CA.Inv.Foundation-12|<app id or name>=yyyy-MM-dd' to CAInventory.AcceptedFindings." -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $exclusions
        }
        if (@($exclusions | Where-Object Unread).Count -gt 0) { throw 'A role definition could not be read, or Graph did not return the user conditions of a policy, so it is not known whether each excluded app is covered.' }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $exclusions.Count 'app exclusion') $(if ($exclusions.Count -eq 1) { 'exists' } else { 'exist' }), and none of them is a gap; the table says why.$($accepted.Note)" -Table $rows -Evidence $exclusions
    }
    catch { Complete-CAInvTest -Investigate -Summary "Application exclusion data unavailable: $($_.Exception.Message)" }
}
