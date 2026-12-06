function Test-MpCAInvFoundation01 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-01',Title='License coverage for CA controls',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='High',UserImpact='Low',ImplementationCost='High',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP1) {
            return Complete-CAInvTest -Passed $false -Summary 'No Entra ID P1 capability detected; Conditional Access is not licensable.' -Evidence $licenses
        }
        if (-not $licenses.EntraIdP2 -or -not $licenses.IntunePlan1) {
            return Complete-CAInvTest -Investigate -Summary 'P1 is present. Confirm whether risk/PIM or device-compliance controls requiring missing P2/Intune capabilities are planned.' -Evidence $licenses
        }
        Complete-CAInvTest -Passed $true -Summary 'P1, P2 and Intune capabilities are present. This does not establish per-user license assignment or planned-control coverage.' -Evidence $licenses
    }
    catch { Complete-CAInvTest -Investigate -Summary "License data unavailable: $($_.Exception.Message)" }
}
