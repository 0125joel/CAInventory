function Test-MpCAInvDevice01 {
    [MaesterTest(Id='MP.CA.Inv.Device-01',Title='Device population',Product='intune',RelatedProduct='entra',Feature='device-enrollment',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag='Device',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $devices = @(Read-CAInvGraph 'devices?$select=id,deviceId,displayName,operatingSystem,trustType,isCompliant,isManaged,accountEnabled')
        $managed = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,azureADDeviceId,deviceName,complianceState,operatingSystem,managementAgent')
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($devices.Count) Entra devices and $($managed.Count) Intune managed devices; this is not compliance proof."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device populations could not both be inventoried: $($_.Exception.Message)" }
}
