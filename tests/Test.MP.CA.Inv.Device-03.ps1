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
        $rows = @($devices | Group-Object { [string](Get-CAInvProperty $_ 'complianceState' 'unknown') } | Sort-Object Count -Descending | ForEach-Object {
            [pscustomobject]@{ 'Compliance state' = (Get-Culture).TextInfo.ToTitleCase($_.Name); Devices = $_.Count }
        })
        $summary = "$($compliant.Count) of $(Format-CAInvCount $devices.Count 'managed device') $(if ($compliant.Count -eq 1 -or $devices.Count -eq 1) { 'is' } else { 'are' }) compliant."
        Complete-CAInvTest -Passed ($compliant.Count -gt 0) -Summary $summary -Table $rows -Expected 'At least one managed device is compliant, so a compliant-device grant can be met.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-device compliance could not be assessed: $($_.Exception.Message)" }
}
