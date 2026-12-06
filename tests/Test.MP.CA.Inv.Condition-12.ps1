function Test-MpCAInvCondition12 {
    [MaesterTest(Id='MP.CA.Inv.Condition-12',Title='Global Secure Access and compliant network',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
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
        $settings = @(Read-CAInvGraph -Uri 'networkAccess/settings' -ApiVersion beta)
        if ($settings.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'A compliant-network location exists, but Global Secure Access settings returned no data.'
        }
        Complete-CAInvTest -Investigate -Summary 'Global Secure Access settings are present. Review compliant-network use and scope in CA policies.' -Evidence $compliant
    }
    catch { Complete-CAInvTest -Investigate -Summary "Global Secure Access could not be assessed: $($_.Exception.Message)" }
}
