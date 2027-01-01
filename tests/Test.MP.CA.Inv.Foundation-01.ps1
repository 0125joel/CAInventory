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
        $link = [ordered]@{ 'Conditional Access license requirements' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview#license-requirements' }
        if (-not $licenses.EntraIdP1) {
            $fix = Format-CAInvFix -Goal 'license Entra ID P1 for the tenant.' -Steps @(
                'Buy Microsoft Entra ID P1, or a plan that includes it.'
                'Run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'The tenant has no Entra ID P1 license, which Conditional Access needs. Policies from an expired license keep working, but nobody can change them.' -Table $rows -Expected 'Entra ID P1, or a plan that includes it, is licensed for the tenant.' -Evidence ([pscustomobject]@{ licenses = $licenses }) -Fix $fix
        }
        if (-not $licenses.EntraIdP2 -or -not $licenses.IntunePlan1) {
            # What the policies ask for shows which of these licenses this tenant needs.
            $active = @(Read-CAInvGraph 'identity/conditionalAccess/policies' | Where-Object { $_.state -in 'enabled', 'enabledForReportingButNotEnforced' })
            $needs = @(foreach ($policy in $active) {
                $risk = @(foreach ($name in 'userRiskLevels', 'signInRiskLevels', 'insiderRiskLevels', 'agentIdRiskLevels') { Get-CAInvProperty $policy "conditions.$name" @() | Where-Object { $_ } }).Count -gt 0
                # A policy with another control to choose, such as MFA or a hybrid joined device, works without Intune.
                $device = Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantDevice', 'compliantApplication'
                $lacks = @(if ($risk -and -not $licenses.EntraIdP2) { 'Entra ID P2' }; if ($device -and -not $licenses.IntunePlan1) { 'Intune Plan 1' })
                if ($lacks.Count -gt 0) { [pscustomobject]@{ id = $policy.id; displayName = $policy.displayName; state = $policy.state; Needs = $lacks -join ' and ' } }
            })
            $evidence = [pscustomobject]@{ licenses = $licenses; policies = @(Get-CAInvPolicyEvidence $active) }
            if ($needs.Count -gt 0) {
                $policyRows = @($needs | Sort-Object displayName | ForEach-Object {
                    $row = Get-CAInvPolicyRow -Policy $_
                    [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Missing license' = $_.Needs }
                })
                $p2 = @($needs | Where-Object { $_.Needs -match 'P2' } | ForEach-Object displayName)
                $intune = @($needs | Where-Object { $_.Needs -match 'Intune' } | ForEach-Object displayName)
                $steps = @(
                    if ($p2.Count) { "Add Entra ID P2, or open $(Format-CAInvFixName $p2) in **Entra ID** > **Conditional Access** > **Policies** and remove the risk condition." }
                    if ($intune.Count) { "Add Intune Plan 1, or open $(Format-CAInvFixName $intune) and remove the compliant device or app protection grant control." }
                    'Run the test again.'
                )
                $watch = @(
                    if ($p2.Count) { 'Without its risk condition a policy applies to every sign-in. A block policy then locks users out.' }
                    'Check what each policy protects before you remove anything from it.'
                )
                $fix = Format-CAInvFix -Goal 'make your policies and licenses match.' -Steps $steps -WatchOut $watch -Link $link
                return Complete-CAInvTest -Passed $false -Summary "$($needs.Count) $(if ($needs.Count -eq 1) { 'policy that is on or in report-only needs' } else { 'policies that are on or in report-only need' }) a license this tenant does not have." -PolicyTable $policyRows -Table $rows -Expected 'Every license your policies need is present. Add the missing license, or leave out the controls that depend on it.' -AffectedObjects $needs -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
            }
            $without = @(
                if (-not $licenses.EntraIdP2) { "Without Entra ID P2, policies based on user, sign-in or agent risk$(if (-not $licenses.EntraIdGovernance) { ' and PIM' }) cannot be used." }
                if (-not $licenses.IntunePlan1) { 'Without Intune Plan 1, a policy cannot require a compliant device or app protection.' }
            ) -join ' '
            $absent = @(if (-not $licenses.EntraIdP2) { 'Entra ID P2' }; if (-not $licenses.IntunePlan1) { 'Intune Plan 1' }) -join ' or '
            return Complete-CAInvTest -Passed $true -Summary "Entra ID P1 is licensed and no policy that is on or in report-only needs $absent." -Table $rows -Fact ([ordered]@{ 'Not licensed' = $without }) -Evidence $evidence -Fix 'Nothing to fix.'
        }
        Complete-CAInvTest -Passed $true -Summary 'Entra ID P1, Entra ID P2 and Intune Plan 1 are all licensed in this tenant.' -Table $rows -Evidence ([pscustomobject]@{ licenses = $licenses }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "License data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All', 'Policy.Read.All') }
}
