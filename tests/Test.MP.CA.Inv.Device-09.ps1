function Test-MpCAInvDevice09 {
    [MaesterTest(Id='MP.CA.Inv.Device-09',Title='App protection policy as a CA dependency',Product='intune',RelatedProduct='entra',Feature='app-protection',Area='access-control',ResourceType='Policy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $mam = @($policies | Where-Object {
            $_.state -ne 'disabled' -and
                @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'compliantApplication'
        })
        $ios = @(Read-CAInvGraph 'deviceAppManagement/iosManagedAppProtections')
        $android = @(Read-CAInvGraph 'deviceAppManagement/androidManagedAppProtections')
        $protections = @($ios) + @($android)
        if ($protections.Count -eq 0 -and $mam.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No app protection policies or non-disabled CA policies requiring app protection were found.'
        }
        foreach ($protection in $protections) {
            if ($null -eq (Get-CAInvProperty $protection 'isAssigned')) {
                return Complete-CAInvTest -Investigate -Summary 'At least one app protection policy does not expose assignment state.'
            }
        }
        $assigned = @($protections | Where-Object { $_.isAssigned -eq $true })
        $unassigned = @($protections | Where-Object { $_.isAssigned -eq $false })
        $empty = @($assigned | Where-Object { (Get-CAInvProperty $_ 'deployedAppCount' 0) -le 0 })
        if ($mam.Count -gt 0 -and ($assigned.Count -eq 0 -or $empty.Count -gt 0)) {
            return Complete-CAInvTest -Passed $false -Summary 'A non-disabled CA policy requires app protection, but no assigned protection exists or an assigned protection has no deployed apps.' -Evidence $protections
        }
        if ($unassigned.Count -gt 0 -or $empty.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Review unassigned app protection policies and assigned policies with no deployed applications.' -Evidence $protections
        }
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($assigned.Count) assigned app protection policies; assignment coverage of the CA audience is a separate check." -Evidence $assigned
    }
    catch { Complete-CAInvTest -Investigate -Summary "App protection dependencies could not be completely assessed: $($_.Exception.Message)" }
}
