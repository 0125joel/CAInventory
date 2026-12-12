function Test-MpCAInvFoundation09 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-09',Title='Baseline MFA policy for all users',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre=('T1078.004','T1110'),Control=('cis-m365:5.2.2.2','cisa-scuba:MS.AAD.3.2'),Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # Any user target qualifies as compensation for an exclusion; only an all-users policy is the baseline.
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
        $paths = @('applications.includeApplications', 'platforms.includePlatforms', 'platforms.excludePlatforms', 'locations.includeLocations',
            'locations.excludeLocations', 'clientAppTypes', 'userRiskLevels', 'signInRiskLevels', 'insiderRiskLevels', 'devices.deviceFilter.rule',
            'authenticationFlows.transferMethods')
        # The Microsoft template "Require MFA for all users" targets All resources with no other condition, so a
        # policy that narrows the resources or the sign-ins it applies to is not the baseline.
        $allScoped = @(foreach ($policy in $mfaPolicies) {
            $v = @{}
            foreach ($path in $paths) { $v[$path] = @(Get-CAInvProperty $policy "conditions.$path" @() | Where-Object { $_ -and $_ -ne 'none' }) }
            $reasons = @(
                if ($v['applications.includeApplications'] -notcontains 'All') { 'does not target All resources' }
                if (($v['platforms.includePlatforms'].Count -and $v['platforms.includePlatforms'] -notcontains 'all') -or $v['platforms.excludePlatforms'].Count) { 'device platforms' }
                if (($v['locations.includeLocations'].Count -and $v['locations.includeLocations'] -notcontains 'All') -or $v['locations.excludeLocations'].Count) { 'locations' }
                if ($v['clientAppTypes'].Count -and $v['clientAppTypes'] -notcontains 'all') { 'client apps' }
                if ($v['userRiskLevels'].Count) { 'user risk' }
                if ($v['signInRiskLevels'].Count) { 'sign-in risk' }
                if ($v['insiderRiskLevels'].Count) { 'insider risk' }
                if ($v['devices.deviceFilter.rule'].Count) { 'device filter' }
                if ($v['authenticationFlows.transferMethods'].Count) { 'authentication flows' }
            )
            [pscustomobject]@{
                Policy = $policy
                Reasons = $reasons
                Requires = if (Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '') { 'Authentication strength' } else { 'MFA' }
            }
        })
        $scoped = @($allScoped | Where-Object { @(Get-CAInvProperty -InputObject $_.Policy -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' })
        $notBaseline = @($scoped | Where-Object { $_.Reasons.Count })
        $baseline = @($scoped | Where-Object { -not $_.Reasons.Count } | ForEach-Object Policy)
        $expected = 'An enabled policy includes all users, targets All resources with no other condition, and requires MFA or an authentication strength, without an OR alternative that skips it.'
        if ($baseline.Count -eq 0) {
            $rows = @($notBaseline | Sort-Object { $_.Policy.displayName } | ForEach-Object {
                $conditions = @($_.Reasons | Where-Object { $_ -ne 'does not target All resources' })
                $text = @($(if ($_.Reasons -contains 'does not target All resources') { 'Does not target All resources' }), $(if ($conditions.Count) { "Narrowed by $($conditions -join ', ')" }) | Where-Object { $_ }) -join '; '
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $_.Policy).Policy; Requires = $_.Requires; 'Why not baseline' = $text }
            })
            $summary = if ($notBaseline.Count) { "No enabled all-users MFA policy targets All resources without narrowing conditions, so there is no MFA baseline. $(Format-CAInvCount $notBaseline.Count 'policy' 'policies') $(if ($notBaseline.Count -eq 1) { 'requires' } else { 'require' }) MFA for all users, but only for part of the sign-ins." }
                else { 'No enabled policy includes all users and requires MFA or an authentication strength, so there is no MFA baseline.' }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects @($notBaseline | ForEach-Object Policy) -AffectedObjectType ConditionalAccess -Evidence @($notBaseline | ForEach-Object Policy)
        }
        $complete = @($baseline | Where-Object { -not @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @()).Count })
        if ($complete.Count -eq 0) {
            $spCache = @{}
            $rows = @(foreach ($policy in ($baseline | Sort-Object displayName)) {
                foreach ($appId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @())) {
                    $appKey = [string]$appId
                    if (-not $spCache.ContainsKey($appKey)) {
                        $spCache[$appKey] = if ($appKey -eq 'Office365') { @('Office 365') } else {
                            $safeId = $appKey.Replace("'", "''")
                            @(@(Read-CAInvGraph -Uri "servicePrincipals?`$filter=appId eq '$safeId'&`$select=id,appId,displayName" -ApiVersion v1.0).displayName)
                        }
                    }
                    $name = @($spCache[$appKey]) -join ', '
                    [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $policy).Policy; 'Excluded application' = $(if ($name) { $name } else { "Not found in this tenant ($appKey)" }) }
                }
            })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $baseline.Count 'enabled policy' 'enabled policies') $(if ($baseline.Count -eq 1) { 'requires' } else { 'require' }) MFA for all users on All resources, but every one excludes applications, so sign-ins to those apps skip the baseline." -Table $rows -Expected 'At least one baseline MFA policy has no application exclusions, or each excluded app is deliberate and covered by another MFA policy.' -AffectedObjects $baseline -AffectedObjectType ConditionalAccess -Evidence $baseline
        }
        $qualifying = @($allScoped | Where-Object { -not $_.Reasons.Count -and -not @(Get-CAInvProperty -InputObject $_.Policy -Path 'conditions.applications.excludeApplications' -Default @()).Count } | ForEach-Object Policy)
        $exclusions = Get-CAInvExclusionCoverage -Policies $qualifying
        if ($exclusions.Verdict -ne 'Passed') {
            return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'The MFA baseline does not reach every user.' -AffectedObjects $complete
        }
        $rows = if ($exclusions.Rows.Count -gt 0) { $exclusions.Rows } else { @($scoped | Where-Object { $_.Policy -in $complete } | Sort-Object { $_.Policy.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Requires = $_.Requires }
        }) }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $complete.Count 'enabled policy' 'enabled policies') $(if ($complete.Count -eq 1) { 'includes' } else { 'include' }) all users, $(if ($complete.Count -eq 1) { 'targets' } else { 'target' }) All resources without narrowing conditions and $(if ($complete.Count -eq 1) { 'requires' } else { 'require' }) MFA or an authentication strength.$($exclusions.Note)" -Table $rows -AffectedObjects $complete -AffectedObjectType ConditionalAccess -Evidence $complete
    }
    catch {
        Complete-CAInvTest -Investigate -Summary "Could not read baseline MFA policy data: $($_.Exception.Message)"
    }
}
