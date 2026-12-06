function Test-MpCaiCondition12 {
    [MaesterTest(Id='MP.CAI.Condition-12',Title='Global Secure Access and compliant network',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $locations = @(Read-CaiGraph -Uri 'identity/conditionalAccess/namedLocations')
        $compliant = @($locations | Where-Object {
            (Get-CaiProperty $_ '@odata.type' '') -match 'compliantNetworkNamedLocation'
        })
        if ($compliant.Count -eq 0) {
            return Complete-CaiTest -Skipped -Summary 'No compliant-network named location was found; this check does not apply.'
        }
        $settings = @(Read-CaiGraph -Uri 'networkAccess/settings' -ApiVersion beta)
        if ($settings.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'A compliant-network location exists, but Global Secure Access settings returned no data.'
        }
        Complete-CaiTest -Investigate -Summary 'Global Secure Access settings are present. Review compliant-network use and scope in CA policies.' -Evidence $compliant
    }
    catch { Complete-CaiTest -Investigate -Summary "Global Secure Access could not be assessed: $($_.Exception.Message)" }
}
