function Test-MpCAInvDevice01 {
    [MaesterTest(Id='MP.CA.Inv.Device-01',Title='Device population',Product='intune',RelatedProduct='entra',Feature='device-enrollment',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag='Device',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $devices = @(Read-CAInvGraph 'devices?$select=id,deviceId,displayName,operatingSystem,trustType,isCompliant,isManaged,accountEnabled')
        $managed = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,azureADDeviceId,deviceName,complianceState,operatingSystem,managementAgent')
        $rows = @(
            [pscustomobject]@{ Source = 'Entra devices'; Devices = $devices.Count }
            [pscustomobject]@{ Source = 'Intune managed devices'; Devices = $managed.Count }
        )
        $facts = [ordered]@{}
        if ($devices.Count -gt 500 -or $managed.Count -gt 500) { $facts['Raw data'] = 'The raw data holds the first 500 devices of each list.' }
        $evidence = @([pscustomobject]@{ entraDevices = @($devices | Select-Object -First 500); managedDevices = @($managed | Select-Object -First 500) })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "The tenant has $(Format-CAInvCount $devices.Count 'Entra device') and $(Format-CAInvCount $managed.Count 'Intune managed device')." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Device-02` checks that each platform has a compliance policy.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The device counts could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Device.Read.All', 'DeviceManagementManagedDevices.Read.All') }
}
