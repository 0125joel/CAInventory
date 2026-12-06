function Test-MpCaiFoundation01 {
    [MaesterTest(Id='MP.CAI.Foundation-01',Title='License coverage for CA controls',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CaiLicense
        if (-not $licenses.EntraIdP1) {
            return Complete-CaiTest -Passed $false -Summary 'No Entra ID P1 capability detected; Conditional Access is not licensable.' -Evidence $licenses
        }
        if (-not $licenses.EntraIdP2 -or -not $licenses.IntunePlan1) {
            return Complete-CaiTest -Investigate -Summary 'P1 is present. Confirm whether risk/PIM or device-compliance controls requiring missing P2/Intune capabilities are planned.' -Evidence $licenses
        }
        Complete-CaiTest -Passed $true -Summary 'P1, P2 and Intune capabilities are present. This does not establish per-user license assignment or planned-control coverage.' -Evidence $licenses
    }
    catch { Complete-CaiTest -Investigate -Summary "License data unavailable: $($_.Exception.Message)" }
}
