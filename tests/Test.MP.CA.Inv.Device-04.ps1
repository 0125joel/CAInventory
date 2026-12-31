function Test-MpCAInvDevice04 {
    [MaesterTest(Id='MP.CA.Inv.Device-04',Title='Every platform that must be compliant has a compliance policy',Product='intune',RelatedProduct='entra',Feature='device-compliance',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'DeviceManagementConfiguration.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory'
    # Policies that a person has to judge, so no permission helps: the reason per policy.
    $byHand = [System.Collections.Generic.List[object]]::new()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        $compliancePolicies = @()
        $coverage = Read-CAInvComplianceByPlatform -Policy ([ref]$compliancePolicies)
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $allPlatforms = @('Windows', 'iOS', 'Android', 'macOS')
        $names = @{ windows='Windows'; iOS='iOS'; android='Android'; macOS='macOS' }
        $notJudged = @{ linux='Linux'; windowsPhone='Windows Phone' }
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $relevant = 0
        # Policies that ask for a compliant device only where this check has nothing to compare.
        $nothing = 0
        # Learn (grant): only Windows supports hybrid join, so next to a compliant device it is a way around it only there.
        $hybrid = [System.Collections.Generic.List[object]]::new()
        $linux = [System.Collections.Generic.List[object]]::new()
        $stepUp = [System.Collections.Generic.List[object]]::new()
        $actionOnly = [System.Collections.Generic.List[object]]::new()
        $gaps = @(foreach ($policy in $policies) {
            try {
                $state = [string](Get-CAInvProperty $policy 'state' '')
                if (-not $state) { throw 'A Conditional Access policy has no state.' }
                # A state or an operator that this pack does not know does not count here; Resolve-CAInvUnknownSetting reads the policy both ways.
                if ($state -ne 'enabled') { continue }
                $controls = @(Get-CAInvProperty $policy 'grantControls.builtInControls' @())
                if ('compliantDevice' -notin $controls) { continue }
                if (-not (Get-CAInvProperty $policy 'grantControls.operator')) { throw 'A policy requiring device compliance has no grant operator.' }
                if (-not (Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantDevice', 'domainJoinedDevice')) { continue }
                $orHybrid = -not (Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantDevice')
                if (Test-CAInvPolicyNoTarget $policy) { $stepUp.Add($policy); continue }
                $nobody = Get-CAInvPolicyReachesNobody -Policy $policy
                # A policy that applies to nobody blocks nobody.
                if ($nobody -eq 'Yes') { continue }
                # First where the policy applies, then what it asks: one for only an authentication context never meets a normal sign-in.
                if (Test-CAInvPolicyOnlyStepUp $policy) { $stepUp.Add($policy); continue }
                if ((Get-CAInvPolicyTarget -Policy $policy).Kind -eq 'Action') { $actionOnly.Add($policy); continue }
                $include = @(Get-CAInvProperty $policy 'conditions.platforms.includePlatforms' @())
                $exclude = @(Get-CAInvProperty $policy 'conditions.platforms.excludePlatforms' @())
                $target = if ($include.Count -eq 0 -or 'all' -in $include) { @($allPlatforms) } else {
                    @(foreach ($item in $include) {
                        # Judged below, after the other platforms: these two never hide a gap in those.
                        if ($notJudged.ContainsKey([string]$item)) { continue }
                        if (-not $names.ContainsKey([string]$item)) { throw "Unknown included platform '$item'." }
                        $names[[string]$item]
                    })
                }
                if (($include.Count -eq 0 -or 'all' -in $include) -and 'linux' -notin $exclude) { $linux.Add($policy) }
                if ($orHybrid -and 'Windows' -in $target -and 'windows' -notin $exclude) { $target = @($target | Where-Object { $_ -ne 'Windows' }); $hybrid.Add($policy) }
                # Learn (policy-agent-user): only a Windows 365 Cloud PC for Agents can be compliant for the account of an agent.
                $people = Get-CAInvPolicyReachesNobody -Policy $policy -People
                if ($people -eq 'Yes') { $target = @($target | Where-Object { $_ -eq 'Windows' }) }
                $excluded = @(foreach ($item in $exclude) {
                    # Linux and Windows Phone are not judged here, so excluding them changes nothing.
                    if ($notJudged.ContainsKey([string]$item)) { continue }
                    if (-not $names.ContainsKey([string]$item)) { throw "Unknown excluded platform '$item'." }
                    $names[[string]$item]
                })
                $target = @($target | Sort-Object -Unique | Where-Object { $_ -notin $excluded })
                if ($target.Count -gt 0) { $relevant++ } else { $nothing++ }
                $open = @($target | Where-Object { -not $coverage[$_] })
                $proven = @($open | Where-Object { $people -eq 'No' -or ($nobody -eq 'No' -and $_ -eq 'Windows') })
                if ($proven.Count -eq 0 -and $open.Count -gt 0) {
                    $reason = 'It is not known whether the policy applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.'
                    $byHand.Add([pscustomobject]@{ Policy = [string]$policy.displayName; Reason = $reason; Step = "Check who it applies to, and whether $($open -join ', ') needs a compliance policy, in" })
                    throw $reason
                }
                foreach ($platform in $proven) {
                    [pscustomobject]@{ PolicyId=$policy.id; PolicyName=$policy.displayName; Platform=$platform; State=$state }
                }
                $skipped = @(if ('all' -notin $include) { $include | Where-Object { $notJudged.ContainsKey([string]$_) -and $_ -notin $exclude } | ForEach-Object { $notJudged[[string]$_] } }) -join ' and '
                if ($skipped) {
                    $byHand.Add([pscustomobject]@{ Policy = [string]$policy.displayName; Reason = "This check does not judge $skipped."; Step = "This check does not judge $skipped; check" })
                    throw "This check does not judge $skipped."
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $platformRows = @($allPlatforms | ForEach-Object { [pscustomobject]@{ Platform = $_; 'Assigned compliance policy' = $(if ($coverage[$_]) { 'Yes' } else { 'None' }) } })
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies); compliancePolicies = @($compliancePolicies); gaps = @($gaps) })
        $facts = [ordered]@{}
        if ($stepUp.Count -gt 0) { $facts['Not counted'] = Get-CAInvStepUpNote $stepUp.ToArray() }
        if ($actionOnly.Count -gt 0) { $facts['Not counted, user action'] = "$(Format-CAInvFixName @($actionOnly | ForEach-Object displayName)): only for an action, such as registering security information or a device, and not for a normal sign-in." }
        if ($hybrid.Count -gt 0) { $facts['Not counted on Windows'] = "$(Format-CAInvFixName @($hybrid | ForEach-Object displayName)): a hybrid joined device is enough there." }
        if ($linux.Count -gt 0) { $facts['Not judged'] = "Linux. $(Format-CAInvFixName @($linux | ForEach-Object displayName)) $(if ($linux.Count -eq 1) { 'covers' } else { 'cover' }) it too." }
        if ($gaps.Count -gt 0) {
            $gapPolicies = @($policies | Where-Object { [string]$_.id -in @($gaps | ForEach-Object { [string]$_.PolicyId }) })
            $rows = @(foreach ($gap in $gaps) {
                $policy = @($gapPolicies | Where-Object { [string]$_.id -eq [string]$gap.PolicyId })[0]
                [pscustomobject]@{ Policy = $gap.PolicyName; State = (Get-CAInvPolicyRow -Policy $policy).State; Platform = $gap.Platform; 'Assigned compliance policy' = 'None' }
            })
            # A report-only policy of the target set counts as On, but stops nobody yet. With a condition, a policy stops people only there.
            $timing = Get-CAInvPolicyTiming $gapPolicies
            $limitNote = Get-CAInvPolicyLimitNote $gapPolicies -Allow Platforms
            if ($limitNote) { $facts['Applies to part of the sign-ins'] = $limitNote }
            # Learn: a device without a compliance policy is compliant by default, and not compliant when the tenant sets that.
            $effect = "$(if ($timing.When -eq 'Later') { 'Once on, a device there' } else { 'A device there' }) is blocked or gets in unchecked$(if ($limitNote) { ' where the policy applies' })$(if ($timing.When -eq 'Mixed') { ', or will be once every policy is on' })."
            $facts['Blocked or unchecked'] = '`MP.CA.Inv.Device-05` judges the setting that decides, for a device without a compliance policy.'
            $affected = @($gaps | Group-Object PolicyId | ForEach-Object { [pscustomobject]@{ id = $_.Name; displayName = $_.Group[0].PolicyName } })
            $summary = "$(Format-CAInvCount $affected.Count 'policy' 'policies') $(if ($affected.Count -eq 1) { 'requires' } else { 'require' }) a compliant device on a platform without a compliance policy. $effect"
            if ($unread.Count -gt 0) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'policy' -Plural 'policies').Trim() }
            $platforms = @($gaps | ForEach-Object Platform | Sort-Object -Unique) -join ', '
            $names = @($affected | ForEach-Object displayName)
            $fix = Format-CAInvFix -Goal "give $platforms a compliance policy, or block it." -Steps @(
                "For a platform you support: in the Microsoft Intune admin center, go to **Devices** > **Compliance**. Assign the policy you have, or create one and assign it to the users of $(Format-CAInvFixName $names)."
                'For a platform you do not support: first block it in another Conditional Access policy.'
                "Then in $(Format-CAInvFixName $names), go to **Conditions** > **Device platforms** and exclude it."
            ) -WatchOut 'Without the block, an excluded platform gets in without a compliant device. `MP.CA.Inv.Device-12` does not check a platform you excluded here.'
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected 'Every platform that a compliant-device policy covers has an assigned compliance policy. Assign one, or exclude the platform from the policy.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($relevant -eq 0 -and $nothing -gt 0) { return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $nothing 'policy' 'policies') $(if ($nothing -eq 1) { 'asks' } else { 'ask' }) for a compliant device, but not on a platform that this check can compare." -Fact $facts -Evidence $raw -Fix 'Nothing to fix for this check.' }
        if ($relevant -eq 0) { return Complete-CAInvTest -Passed $true -Summary "No policy that is on and applies to anybody requires a compliant device$(if ($stepUp.Count + $actionOnly.Count -gt 0) { ' at sign-in' }), so there is no coverage to compare." -Fact $facts -Evidence $raw -Fix 'Nothing to fix: no policy requires a compliant device.' }
        Complete-CAInvTest -Passed $true -Summary 'Every checked platform that a compliant-device policy covers has an assigned compliance policy.' -Table $platformRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch {
        $message = $_.Exception.Message
        $fix = if ($byHand.Count -gt 0 -and @($unread | Where-Object { $_ -notin $byHand.Reason }).Count -eq 0) {
            Format-CAInvFix -Goal 'judge by hand what the check cannot.' -Steps @(
                $byHand | Group-Object Step | ForEach-Object { "$($_.Name) $(Format-CAInvFixName @($_.Group.Policy)) by hand." }
                if (@($byHand | Where-Object Reason -like 'It is not known*').Count -gt 0) { 'If a role definition could not be read, grant `RoleManagement.Read.Directory` and run the test again.' }
            )
        }
        else { Get-CAInvReadFix -Permission $permission }
        Complete-CAInvTest -Investigate -Summary "Device-compliance policy dependencies could not be assessed: $message" -Fix $fix
    }
}
