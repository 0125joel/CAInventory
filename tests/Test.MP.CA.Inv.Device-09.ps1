function Test-MpCAInvDevice09 {
    [MaesterTest(Id='MP.CA.Inv.Device-09',Title='App protection policy as a CA dependency',Product='intune',RelatedProduct='entra',Feature='app-protection',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # With OR and another control, a user can meet the grant without app protection, so the policy does not depend on it.
        function Test-RequiresAppProtection($Policy) {
            $controls = @(Get-CAInvProperty $Policy 'grantControls.builtInControls' @() | Where-Object { $_ })
            if ($controls -notcontains 'compliantApplication') { return $false }
            $others = $controls.Count - 1 + [int][bool](Get-CAInvProperty $Policy 'grantControls.authenticationStrength.id' '') +
                @(Get-CAInvProperty $Policy 'grantControls.termsOfUse' @() | Where-Object { $_ }).Count +
                @(Get-CAInvProperty $Policy 'grantControls.customAuthenticationFactors' @() | Where-Object { $_ }).Count
            return $others -eq 0 -or [string](Get-CAInvProperty $Policy 'grantControls.operator' '') -eq 'AND'
        }
        # A policy that applies to nobody blocks nobody.
        $nobody = @{}
        $mam = @($policies | Where-Object { $_.state -ne 'disabled' -and (Test-RequiresAppProtection $_) } | Where-Object { ($nobody[[string]$_.id] = Get-CAInvPolicyReachesNobody -Policy $_) -ne 'Yes' })
        $ios = @(Read-CAInvGraph 'deviceAppManagement/iosManagedAppProtections')
        $android = @(Read-CAInvGraph 'deviceAppManagement/androidManagedAppProtections')
        $protections = @($ios) + @($android)
        $rows = @(
            @($ios | ForEach-Object { [pscustomobject]@{ 'App protection policy' = [string]$_.displayName; Platform = 'iOS'; Assigned = $(if ($null -eq (Get-CAInvProperty $_ 'isAssigned')) { 'Not known' } else { Get-CAInvProperty $_ 'isAssigned' }); 'Deployed apps' = $(if ($null -eq (Get-CAInvProperty $_ 'deployedAppCount')) { 'Not known' } else { Get-CAInvProperty $_ 'deployedAppCount' }) } })
            @($android | ForEach-Object { [pscustomobject]@{ 'App protection policy' = [string]$_.displayName; Platform = 'Android'; Assigned = $(if ($null -eq (Get-CAInvProperty $_ 'isAssigned')) { 'Not known' } else { Get-CAInvProperty $_ 'isAssigned' }); 'Deployed apps' = $(if ($null -eq (Get-CAInvProperty $_ 'deployedAppCount')) { 'Not known' } else { Get-CAInvProperty $_ 'deployedAppCount' }) } })
        )
        $evidence = @($protections | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; isAssigned = Get-CAInvProperty $_ 'isAssigned'; deployedAppCount = Get-CAInvProperty $_ 'deployedAppCount' } })
        $mamAffected = @($mam | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        if ($protections.Count -eq 0 -and $mam.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No app protection policy exists and no Conditional Access policy that is on or in report-only and applies to anybody requires one.'
        }
        $assigned = @($protections | Where-Object { (Get-CAInvProperty $_ 'isAssigned') -eq $true })
        $unassigned = @($protections | Where-Object { (Get-CAInvProperty $_ 'isAssigned') -eq $false })
        $unknownAssignment = @($protections | Where-Object { $null -eq (Get-CAInvProperty $_ 'isAssigned') })
        # Only a count that was returned and is 0 proves an empty policy.
        $empty = @($assigned | Where-Object { $null -ne (Get-CAInvProperty $_ 'deployedAppCount' $null) -and [int](Get-CAInvProperty $_ 'deployedAppCount' 0) -le 0 })
        $filled = @($assigned | Where-Object { $_ -notin $empty })
        if ($mam.Count -gt 0 -and $unknownAssignment.Count -eq 0 -and $filled.Count -eq 0) {
            $mam = @($mam | Where-Object { $nobody[[string]$_.id] -eq 'No' })
            if ($mam.Count -eq 0) { throw 'It is not known whether the policy applies to anybody: a role definition could not be read, or Graph did not return the user conditions of the policy.' }
            $mamAffected = @($mam | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
            $summary = "$(Format-CAInvCount $mam.Count 'Conditional Access policy' 'Conditional Access policies') $(if ($mam.Count -eq 1) { 'requires' } else { 'require' }) app protection, but $(if ($assigned.Count -eq 0) { 'no app protection policy is assigned' } else { 'no assigned app protection policy has deployed apps' }), so users cannot meet the grant and are blocked."
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'At least one iOS or Android app protection policy is assigned to the users and has apps deployed to it.' -AffectedObjects $mamAffected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($unknownAssignment.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Assignment state not returned' -Summary 'At least one app protection policy does not report whether it is assigned, so the check cannot tell if users are covered.' -Table $rows -Evidence $evidence
        }
        $unknownApps = @($assigned | Where-Object { $null -eq (Get-CAInvProperty $_ 'deployedAppCount' $null) })
        if ($unknownApps.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Deployed apps not returned' -Summary "$(Format-CAInvCount $unknownApps.Count 'assigned app protection policy' 'assigned app protection policies') $(if ($unknownApps.Count -eq 1) { 'does' } else { 'do' }) not report how many apps it is deployed to, so the check cannot tell if it protects anything." -Table $rows -Evidence $evidence
        }
        if ($unassigned.Count -gt 0 -or $empty.Count -gt 0) {
            $problem = [System.Collections.Generic.List[string]]::new()
            if ($assigned.Count -gt $empty.Count) { $problem.Add("$(Format-CAInvCount ($assigned.Count - $empty.Count) 'app protection policy is' 'app protection policies are') assigned with apps deployed") }
            if ($unassigned.Count -gt 0) { $problem.Add("$(Format-CAInvCount $unassigned.Count 'app protection policy is' 'app protection policies are') not assigned") }
            if ($empty.Count -gt 0) { $problem.Add("$(Format-CAInvCount $empty.Count 'assigned policy has' 'assigned policies have') no deployed apps") }
            return Complete-CAInvTest -Passed $true -Summary "$($problem -join '; '). A policy that is not assigned, or has no apps, protects nobody$(if ($mam.Count -eq 0) { ', but no Conditional Access policy that is on or in report-only and applies to anybody requires app protection' })." -Table $rows -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $assigned.Count 'app protection policy' 'app protection policies') $(if ($assigned.Count -eq 1) { 'is' } else { 'are' }) assigned and $(if ($assigned.Count -eq 1) { 'has' } else { 'have' }) apps deployed." -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "App protection dependencies could not be completely assessed: $($_.Exception.Message)" }
}
