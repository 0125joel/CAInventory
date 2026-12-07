function Test-MpCAInvFoundation01 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-01',Title='License coverage for CA controls',Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='High',UserImpact='Low',ImplementationCost='High',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        $labels = (Read-CAInvConfig -Name 'sku-license-map').capabilities
        $rows = @($licenses.GetEnumerator() | Sort-Object Name | ForEach-Object {
            [pscustomobject]@{ Capability = [string](Get-CAInvProperty -InputObject $labels -Path "$($_.Name).displayName" -Default $_.Name); Licensed = [bool]$_.Value }
        })
        if (-not $licenses.EntraIdP1) {
            return Complete-CAInvTest -Passed $false -Summary 'The tenant has no Entra ID P1 license, so Conditional Access cannot be used.' -Table $rows -Expected 'Entra ID P1, or a plan that includes it, is licensed for the tenant.' -Evidence $licenses
        }
        if (-not $licenses.EntraIdP2 -or -not $licenses.IntunePlan1) {
            $missing = @(if (-not $licenses.EntraIdP2) { 'Entra ID P2' }; if (-not $licenses.IntunePlan1) { 'Intune Plan 1' }) -join ' and '
            return Complete-CAInvTest -Investigate -Summary "Entra ID P1 is licensed, but $missing is missing. Controls that need it, such as risk-based policies, PIM or device compliance, cannot be enforced." -Table $rows -Expected 'Every license your planned controls need is present. Add the missing license, or leave out the controls that depend on it.' -Evidence $licenses
        }
        Complete-CAInvTest -Passed $true -Summary 'Entra ID P1, Entra ID P2 and Intune Plan 1 are all licensed in this tenant.' -Table $rows -Evidence $licenses
    }
    catch { Complete-CAInvTest -Investigate -Summary "License data unavailable: $($_.Exception.Message)" }
}
