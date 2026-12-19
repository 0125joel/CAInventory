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
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "The tenant has $(Format-CAInvCount $devices.Count 'Entra device') and $(Format-CAInvCount $managed.Count 'Intune managed device')." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "The device counts could not be read: $($_.Exception.Message)" }
}
