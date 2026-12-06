function Test-MpCaiDevice09 {
    [MaesterTest(Id='MP.CAI.Device-09',Title='App protection policy as a CA dependency',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) { return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $mam = @($policies | Where-Object {
            $_.state -ne 'disabled' -and
                @(Get-CaiProperty $_ 'grantControls.builtInControls' @()) -contains 'compliantApplication'
        })
        $ios = @(Read-CaiGraph 'deviceAppManagement/iosManagedAppProtections')
        $android = @(Read-CaiGraph 'deviceAppManagement/androidManagedAppProtections')
        $protections = @($ios) + @($android)
        if ($protections.Count -eq 0 -and $mam.Count -eq 0) {
            return Complete-CaiTest -Skipped -Summary 'No app protection policies or non-disabled CA policies requiring app protection were found.'
        }
        foreach ($protection in $protections) {
            if ($null -eq (Get-CaiProperty $protection 'isAssigned')) {
                return Complete-CaiTest -Investigate -Summary 'At least one app protection policy does not expose assignment state.'
            }
        }
        $assigned = @($protections | Where-Object { $_.isAssigned -eq $true })
        $unassigned = @($protections | Where-Object { $_.isAssigned -eq $false })
        $empty = @($assigned | Where-Object { (Get-CaiProperty $_ 'deployedAppCount' 0) -le 0 })
        if ($mam.Count -gt 0 -and ($assigned.Count -eq 0 -or $empty.Count -gt 0)) {
            return Complete-CaiTest -Passed $false -Summary 'A non-disabled CA policy requires app protection, but no assigned protection exists or an assigned protection has no deployed apps.' -Evidence $protections
        }
        if ($unassigned.Count -gt 0 -or $empty.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Review unassigned app protection policies and assigned policies with no deployed applications.' -Evidence $protections
        }
        Complete-CaiTest -Passed $true -Summary "Inventoried $($assigned.Count) assigned app protection policies; assignment coverage of the CA audience is a separate check." -Evidence $assigned
    }
    catch { Complete-CaiTest -Investigate -Summary "App protection dependencies could not be completely assessed: $($_.Exception.Message)" }
}
