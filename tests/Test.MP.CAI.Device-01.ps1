function Test-MpCaiDevice01 {
    [MaesterTest(Id='MP.CAI.Device-01',Title='Device population',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $devices = @(Read-CaiGraph 'devices?$select=id,deviceId,displayName,operatingSystem,trustType,isCompliant,isManaged,accountEnabled')
        $managed = @(Read-CaiGraph 'deviceManagement/managedDevices?$select=id,azureADDeviceId,deviceName,complianceState,operatingSystem,managementAgent')
        Complete-CaiTest -Passed $true -Summary "Inventoried $($devices.Count) Entra devices and $($managed.Count) Intune managed devices; this is not compliance proof."
    }
    catch { Complete-CaiTest -Investigate -Summary "Device populations could not both be inventoried: $($_.Exception.Message)" }
}
