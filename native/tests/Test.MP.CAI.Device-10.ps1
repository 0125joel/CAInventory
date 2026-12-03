function Test-MpCaiDevice10 {
    [MaesterTest(Id='MP.CAI.Device-10',Title='Defender connector',Severity='Low',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) { return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $connectors = @(Read-CaiGraph 'deviceManagement/mobileThreatDefenseConnectors')
        if ($connectors.Count -gt 0) {
            $available = @($connectors | Where-Object { $_.partnerState -eq 'available' })
            return Complete-CaiTest -Passed $true -Summary "Inventoried $($connectors.Count) connectors, of which $($available.Count) are available. Inventory does not establish connector health or a recent heartbeat." -Evidence $connectors
        }
        $policies = @(Read-CaiGraph 'deviceManagement/deviceCompliancePolicies?$expand=assignments')
        $usesThreatProtection = @($policies | Where-Object {
            Get-CaiProperty $_ 'deviceThreatProtectionEnabled' $false
        })
        if ($usesThreatProtection.Count -eq 0) {
            return Complete-CaiTest -Skipped -Summary 'No mobile threat defense connector or compliance policy using device threat protection was found.'
        }
        Complete-CaiTest -Investigate -Summary 'No connector was found although a compliance policy uses device threat protection.'
    }
    catch { Complete-CaiTest -Investigate -Summary "Mobile threat defense could not be inventoried: $($_.Exception.Message)" }
}
