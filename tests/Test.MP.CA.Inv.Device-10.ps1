function Test-MpCAInvDevice10 {
    [MaesterTest(Id='MP.CA.Inv.Device-10',Title='Defender connector',Product='intune',Feature='tenant-administration',Area='devices',ResourceType='Connector',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $connectors = @(Read-CAInvGraph 'deviceManagement/mobileThreatDefenseConnectors')
        if ($connectors.Count -gt 0) {
            $available = @($connectors | Where-Object { $_.partnerState -eq 'available' })
            return Complete-CAInvTest -Passed $true -Summary "Inventoried $($connectors.Count) connectors, of which $($available.Count) are available. Inventory does not establish connector health or a recent heartbeat." -Evidence $connectors
        }
        $policies = @(Read-CAInvGraph 'deviceManagement/deviceCompliancePolicies')
        $usesThreatProtection = @($policies | Where-Object {
            Get-CAInvProperty $_ 'deviceThreatProtectionEnabled' $false
        })
        if ($usesThreatProtection.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No mobile threat defense connector or compliance policy using device threat protection was found.'
        }
        Complete-CAInvTest -Investigate -Summary 'No connector was found although a compliance policy uses device threat protection.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Mobile threat defense could not be inventoried: $($_.Exception.Message)" }
}
