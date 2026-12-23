function Test-MpCAInvDevice04 {
    [MaesterTest(Id='MP.CA.Inv.Device-04',Title='Every platform that must be compliant has a compliance policy',Product='intune',RelatedProduct='entra',Feature='device-compliance',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $coverage = Read-CAInvComplianceByPlatform
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $allPlatforms = @('Windows', 'iOS', 'Android', 'macOS')
        $names = @{ windows='Windows'; windowsPhone='Windows'; iOS='iOS'; android='Android'; macOS='macOS' }
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $relevant = 0
        $gaps = @(foreach ($policy in $policies) {
            try {
                $state = [string](Get-CAInvProperty $policy 'state' '')
                if ($state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) { throw "Unknown Conditional Access policy state '$state'." }
                if ($state -ne 'enabled') { continue }
                $controls = @(Get-CAInvProperty $policy 'grantControls.builtInControls' @())
                if ('compliantDevice' -notin $controls) { continue }
                $operator = [string](Get-CAInvProperty $policy 'grantControls.operator' '')
                if ($operator -notin @('AND', 'OR')) { throw 'A policy requiring device compliance has an unknown grant operator.' }
                $strength = [bool](Get-CAInvProperty $policy 'grantControls.authenticationStrength.id' '')
                if ($operator -eq 'OR' -and ($controls.Count + [int]$strength) -gt 1) { continue }
                $nobody = Get-CAInvPolicyReachesNobody -Policy $policy
                # A policy that applies to nobody blocks nobody.
                if ($nobody -eq 'Yes') { continue }
                $relevant++
                $include = @(Get-CAInvProperty $policy 'conditions.platforms.includePlatforms' @())
                $exclude = @(Get-CAInvProperty $policy 'conditions.platforms.excludePlatforms' @())
                $target = if ($include.Count -eq 0 -or 'all' -in $include) { @($allPlatforms) } else {
                    @(foreach ($item in $include) {
                        if (-not $names.ContainsKey([string]$item)) { throw "Unknown included platform '$item'." }
                        $names[[string]$item]
                    })
                }
                # Learn (policy-agent-user): only a Windows 365 Cloud PC for Agents can be compliant for the account of an agent.
                $people = Get-CAInvPolicyReachesNobody -Policy $policy -People
                if ($people -eq 'Yes') { $target = @($target | Where-Object { $_ -eq 'Windows' }) }
                $excluded = @(foreach ($item in $exclude) {
                    # Linux is not one of the platforms judged here, so excluding it changes nothing.
                    if ([string]$item -eq 'linux') { continue }
                    if (-not $names.ContainsKey([string]$item)) { throw "Unknown excluded platform '$item'." }
                    $names[[string]$item]
                })
                $open = @($target | Sort-Object -Unique | Where-Object { $_ -notin $excluded -and -not $coverage[$_] })
                $proven = @($open | Where-Object { $people -eq 'No' -or ($nobody -eq 'No' -and $_ -eq 'Windows') })
                if ($proven.Count -eq 0 -and $open.Count -gt 0) { throw 'It is not known whether the policy applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.' }
                foreach ($platform in $proven) {
                    [pscustomobject]@{ PolicyId=$policy.id; PolicyName=$policy.displayName; Platform=$platform; State=$state }
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        if ($gaps.Count -gt 0) {
            $rows = @($gaps | ForEach-Object { [pscustomobject]@{ Policy = $_.PolicyName; Platform = $_.Platform; Problem = 'No compliance policy is assigned for this platform' } })
            $affected = @($gaps | Group-Object PolicyId | ForEach-Object { [pscustomobject]@{ id = $_.Name; displayName = $_.Group[0].PolicyName } })
            $summary = "$(Format-CAInvCount $affected.Count 'enabled policy' 'enabled policies') $(if ($affected.Count -eq 1) { 'requires' } else { 'require' }) a compliant device on a platform that has no assigned compliance policy, so no device there can be compliant and users on it are blocked."
            return Complete-CAInvTest -Passed $false -Summary "$summary$(Format-CAInvUnreadNote -Reasons $unread -Singular 'policy' -Plural 'policies')" -Table $rows -Expected 'Every platform that a compliant-device policy covers has an assigned compliance policy. Assign one, or exclude the platform from the policy.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $gaps
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($relevant -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No policy requires a compliant device' -Summary 'No enabled policy that applies to anybody requires a compliant device, so there is no coverage to compare.' }
        Complete-CAInvTest -Passed $true -Summary 'Every platform that an enabled compliant-device policy covers has an assigned compliance policy.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device-compliance policy dependencies could not be assessed: $($_.Exception.Message)" }
}
