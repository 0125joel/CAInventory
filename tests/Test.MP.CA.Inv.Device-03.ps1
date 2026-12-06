function Test-MpCAInvDevice03 {
    [MaesterTest(Id='MP.CA.Inv.Device-03',Title='Compliance status of devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,deviceName,complianceState')
        if ($devices.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No managed devices' -Summary 'No Intune managed devices exist, so device compliance could not be assessed.' }
        $compliant = @($devices | Where-Object { $_.complianceState -eq 'compliant' })
        Complete-CAInvTest -Passed ($compliant.Count -gt 0) -Summary "$($compliant.Count) of $($devices.Count) managed devices are compliant. This criterion does not require every device to be compliant."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-device compliance could not be assessed: $($_.Exception.Message)" }
}
