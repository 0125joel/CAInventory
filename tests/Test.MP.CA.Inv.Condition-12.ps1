function Test-MpCAInvCondition12 {
    [MaesterTest(Id='MP.CA.Inv.Condition-12',Title='Global Secure Access and compliant network',Product='entra',Feature='global-secure-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='High',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $locations = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/namedLocations')
        $compliant = @($locations | Where-Object {
            (Get-CAInvProperty $_ '@odata.type' '') -match 'compliantNetworkNamedLocation'
        })
        if ($compliant.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No compliant-network named location was found; this check does not apply.'
        }
        $settings = @(Read-CAInvGraph -Uri 'networkAccess/settings/conditionalAccess' -ApiVersion beta)
        $signaling = [string](Get-CAInvProperty $settings[0] 'signalingStatus' '')
        if ($settings.Count -eq 0 -or -not $signaling) {
            return Complete-CAInvTest -Investigate -Summary 'A compliant-network location exists, but the Global Secure Access Conditional Access signaling status was not returned.'
        }
        if ($signaling -eq 'disabled') {
            return Complete-CAInvTest -Passed $false -Summary 'A compliant-network location exists, but Global Secure Access Conditional Access signaling is disabled, so policies that use it cannot evaluate correctly.' -Evidence $settings
        }
        Complete-CAInvTest -Investigate -Summary "Global Secure Access Conditional Access signaling is $signaling. Review compliant-network use and scope in CA policies." -Evidence $compliant
    }
    catch { Complete-CAInvTest -Investigate -Summary "Global Secure Access could not be assessed: $($_.Exception.Message)" }
}
