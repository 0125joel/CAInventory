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
            # What the policies ask for shows which of these licenses this tenant needs.
            $needs = @(foreach ($policy in @(Read-CAInvGraph 'identity/conditionalAccess/policies' | Where-Object { $_.state -ne 'disabled' })) {
                $risk = @(@(Get-CAInvProperty $policy 'conditions.userRiskLevels' @()) + @(Get-CAInvProperty $policy 'conditions.signInRiskLevels' @()) + @(Get-CAInvProperty $policy 'conditions.insiderRiskLevels' @()) | Where-Object { $_ }).Count -gt 0
                $device = @(@(Get-CAInvProperty $policy 'grantControls.builtInControls' @()) | Where-Object { $_ -in @('compliantDevice', 'compliantApplication') }).Count -gt 0
                $lacks = @(if ($risk -and -not $licenses.EntraIdP2) { 'Entra ID P2' }; if ($device -and -not $licenses.IntunePlan1) { 'Intune Plan 1' })
                if ($lacks.Count -gt 0) { [pscustomobject]@{ id = $policy.id; displayName = $policy.displayName; Needs = $lacks -join ' and ' } }
            })
            if ($needs.Count -gt 0) {
                return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $needs.Count 'policy' 'policies') that $(if ($needs.Count -eq 1) { 'is' } else { 'are' }) on or in report-only $(if ($needs.Count -eq 1) { 'needs' } else { 'need' }) a license this tenant does not have: $((@($needs.Needs) | Sort-Object -Unique) -join ', ')." -Table @($needs | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ Policy = $_.displayName; 'Missing license' = $_.Needs } }) -Expected 'Every license your policies need is present. Add the missing license, or leave out the controls that depend on it.' -AffectedObjects $needs -AffectedObjectType ConditionalAccess -Evidence $licenses
            }
            return Complete-CAInvTest -Passed $true -Summary "Entra ID P1 is licensed and no policy that is on or in report-only needs Entra ID P2 or Intune Plan 1. $missing is missing, so risk-based policies, PIM or device compliance that depend on it cannot be used." -Table $rows -Evidence $licenses
        }
        Complete-CAInvTest -Passed $true -Summary 'Entra ID P1, Entra ID P2 and Intune Plan 1 are all licensed in this tenant.' -Table $rows -Evidence $licenses
    }
    catch { Complete-CAInvTest -Investigate -Summary "License data unavailable: $($_.Exception.Message)" }
}
