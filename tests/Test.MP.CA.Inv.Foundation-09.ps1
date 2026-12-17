function Test-MpCAInvFoundation09 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-09',Title='Baseline MFA policy for all users',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre=('T1078.004','T1110'),Control=('cis-m365:5.2.2.2','cisa-scuba:MS.AAD.3.2'),Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # Which users a policy targets does not matter: the baseline holds when every enabled user ends up covered.
        $mfaPolicies = @(foreach ($policy in $policies) {
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $strength = [bool](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            $operator = Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            $controlCount = $controls.Count + [int]$strength
            if ($policy.state -eq 'enabled' -and
                ($controls -contains 'mfa' -or $strength) -and ($operator -ne 'OR' -or $controlCount -le 1)) {
                $policy
            }
        })
        # The Microsoft template "Require MFA for all users" targets All resources with no other condition, so a
        # policy that narrows the resources or the sign-ins it applies to is not the baseline.
        $allScoped = @(foreach ($policy in $mfaPolicies) {
            # An application filter in include mode narrows the resources; in exclude mode it acts as excluded apps.
            $filterMode = [string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.mode' '')
            $reasons = @(
                if (@(Get-CAInvProperty $policy 'conditions.applications.includeApplications' @()) -notcontains 'All') { 'does not target All resources' }
                if ($filterMode -eq 'include') { 'application filter' }
                Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Label
            )
            [pscustomobject]@{
                Policy = $policy
                Reasons = $reasons
                SkipsApps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()).Count -gt 0 -or $filterMode -eq 'exclude'
                Requires = if (Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '') { 'Authentication strength' } else { 'MFA' }
            }
        })
        $notBaseline = @($allScoped | Where-Object { $_.Reasons.Count })
        $baseline = @($allScoped | Where-Object { -not $_.Reasons.Count } | ForEach-Object Policy)
        $skipsApps = @($allScoped | Where-Object SkipsApps | ForEach-Object Policy)
        $expected = 'Every enabled user is included, and not excluded, by an enabled policy that targets All resources with no other condition and requires MFA or an authentication strength, without an OR alternative that skips it. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($baseline.Count -eq 0) {
            $rows = @($notBaseline | Sort-Object { $_.Policy.displayName } | ForEach-Object {
                $conditions = @($_.Reasons | Where-Object { $_ -ne 'does not target All resources' })
                $text = @($(if ($_.Reasons -contains 'does not target All resources') { 'Does not target All resources' }), $(if ($conditions.Count) { "Narrowed by $($conditions -join ', ')" }) | Where-Object { $_ }) -join '; '
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $_.Policy).Policy; Requires = $_.Requires; 'Why not baseline' = $text }
            })
            $summary = if ($notBaseline.Count) { "No enabled MFA policy targets All resources without narrowing conditions, so there is no MFA baseline. $(Format-CAInvCount $notBaseline.Count 'policy' 'policies') $(if ($notBaseline.Count -eq 1) { 'requires' } else { 'require' }) MFA, but only for part of the sign-ins." }
                else { 'No enabled policy requires MFA or an authentication strength, so there is no MFA baseline.' }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects @($notBaseline | ForEach-Object Policy) -AffectedObjectType ConditionalAccess -Evidence @($notBaseline | ForEach-Object Policy)
        }
        $complete = @($baseline | Where-Object { $_ -notin $skipsApps })
        if ($complete.Count -eq 0) {
            # Keywords Conditional Access accepts in place of an appId; only a GUID goes to the appId filter.
            $keywords = @{ Office365 = 'Office 365'; MicrosoftAdminPortals = 'Microsoft Admin Portals' }
            $spCache = @{}
            $rows = @(foreach ($policy in ($baseline | Sort-Object displayName)) {
                $policyName = (Get-CAInvPolicyRow -Policy $policy).Policy
                foreach ($appId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @())) {
                    $appKey = [string]$appId
                    if (-not $spCache.ContainsKey($appKey)) {
                        $spCache[$appKey] = if ($keywords.ContainsKey($appKey)) { @($keywords[$appKey]) }
                            elseif ($appKey -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
                                @(@(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$appKey'&`$select=id,appId,displayName" -ApiVersion v1.0).displayName)
                            }
                            else { @($appKey) }
                    }
                    $name = @($spCache[$appKey]) -join ', '
                    [pscustomobject]@{ Policy = $policyName; 'Excluded application' = $(if ($name) { $name } else { "Not found in this tenant ($appKey)" }) }
                }
                if ([string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.mode' '') -eq 'exclude') {
                    [pscustomobject]@{ Policy = $policyName; 'Excluded application' = "Apps that match the filter: $([string](Get-CAInvProperty $policy 'conditions.applications.applicationFilter.rule' ''))" }
                }
            })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $baseline.Count 'enabled policy' 'enabled policies') $(if ($baseline.Count -eq 1) { 'requires' } else { 'require' }) MFA on All resources, but every one excludes applications, so sign-ins to those apps skip the baseline." -Table $rows -Expected 'At least one baseline MFA policy has no application exclusions (Microsoft Learn: a baseline MFA policy targeting all users and all resources without any app exclusions; CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.2).' -AffectedObjects $baseline -AffectedObjectType ConditionalAccess -Evidence $baseline
        }
        # A policy that excludes applications or narrows the sign-ins does not count; it is named for an uncovered user.
        $narrowed = @($allScoped | Where-Object { $_.Policy -notin $complete -and $_.Reasons -notcontains 'does not target All resources' } | ForEach-Object Policy)
        $coverage = Get-CAInvUserCoverage -Policies $complete -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'The MFA baseline does not reach every user.' -Expected $expected -AffectedObjects $complete
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($allScoped | Where-Object { $_.Policy -in $complete } | Sort-Object { $_.Policy.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Requires = $_.Requires }
        }) }
        Complete-CAInvTest -Passed $true -Summary "Every user has to use MFA on All resources, through $(Format-CAInvCount $complete.Count 'enabled policy' 'enabled policies') that $(if ($complete.Count -eq 1) { 'targets' } else { 'target' }) All resources without narrowing conditions and $(if ($complete.Count -eq 1) { 'requires' } else { 'require' }) MFA or an authentication strength.$($coverage.Note)" -Table $rows -AffectedObjects $complete -AffectedObjectType ConditionalAccess -Evidence $complete
    }
    catch {
        Complete-CAInvTest -Investigate -Summary "Could not read baseline MFA policy data: $($_.Exception.Message)"
    }
}
