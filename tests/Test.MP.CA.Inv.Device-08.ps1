function Test-MpCAInvDevice08 {
    [MaesterTest(Id='MP.CA.Inv.Device-08',Title='BYOD enrollment restriction',Product='intune',Feature='device-enrollment',Area='devices',ResourceType='Policy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'DeviceManagementServiceConfig.Read.All'
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        # CIS judges the default restriction: it applies to everyone until a restriction with a higher priority is assigned.
        # Beta: v1.0 has no androidForWorkRestriction, so Android Enterprise would never be known (Learn, resource type).
        $configs = @(Read-CAInvGraph -Uri 'deviceManagement/deviceEnrollmentConfigurations' -ApiVersion beta)
        $default = @($configs | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -match 'DefaultPlatformRestrictions' -and (Get-CAInvProperty $_ 'priority' 0) -eq 0 })
        if ($default.Count -ne 1) { throw 'The default device platform restriction was not returned.' }
        $platforms = [ordered]@{ windowsRestriction = 'Windows'; iosRestriction = 'iOS'; macOSRestriction = 'macOS'; androidForWorkRestriction = 'Android Enterprise'; androidRestriction = 'Android' }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Device-08'
        $rows = @(foreach ($key in $platforms.Keys) {
            $restriction = Get-CAInvProperty $default[0] $key
            $personal = Get-CAInvProperty $restriction 'personalDeviceEnrollmentBlocked'
            $state = if ((Get-CAInvProperty $restriction 'platformBlocked') -eq $true) { 'Blocked: the whole platform' }
                elseif ($personal -eq $true) { 'Blocked' }
                elseif ($personal -isnot [bool]) { 'Not known' }
                elseif ($accepted.Names.Contains($platforms[$key])) { 'Allowed, accepted' }
                else { 'Allowed' }
            [pscustomobject]@{ Platform = $platforms[$key]; 'Personal device enrollment' = $state }
        })
        $open = @($rows | Where-Object 'Personal device enrollment' -eq 'Allowed' | ForEach-Object Platform)
        $unread = @($rows | Where-Object 'Personal device enrollment' -eq 'Not known' | ForEach-Object Platform)
        # Shown only: these two have their own restriction.
        $rows += @(foreach ($extra in @{ Key = 'tvosRestriction'; Name = 'tvOS' }, @{ Key = 'visionOSRestriction'; Name = 'visionOS' }) {
            $restriction = Get-CAInvProperty $default[0] $extra.Key
            if ($null -eq $restriction) { continue }
            $personal = Get-CAInvProperty $restriction 'personalDeviceEnrollmentBlocked'
            $state = if ($true -in (Get-CAInvProperty $restriction 'platformBlocked'), $personal) { 'Blocked' } elseif ($personal -is [bool]) { 'Allowed' } else { 'Not known' }
            [pscustomobject]@{ Platform = $extra.Name; 'Personal device enrollment' = "$state, not judged" }
        })
        # Restrictions for groups are shown: they can allow or block what the default does not.
        $other = @($configs | Where-Object { (Get-CAInvProperty $_ '@odata.type' '') -match 'PlatformRestriction' -and $_.id -ne $default[0].id }).Count
        $facts = [ordered]@{}
        if ($other -gt 0) { $facts['Restrictions for groups'] = "$(Format-CAInvCount $other 'other restriction') can differ from the default and $(if ($other -eq 1) { 'is' } else { 'are' }) not judged." }
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        $raw = @($configs | Where-Object { (Get-CAInvProperty $_ '@odata.type' '') -match 'PlatformRestriction' -or $_.id -eq $default[0].id })
        if ($open.Count -gt 0) {
            if ($unread.Count -gt 0) { $facts['Not returned'] = "No value for $($unread -join ', ')." }
            $fix = Format-CAInvFix -Goal "block personal device enrollment on $($open -join ', ')." -Steps @(
                'Check first that devices of the organization are recognized as such, for example through Autopilot, Apple Business Manager or corporate identifiers.'
                'In the Microsoft Intune admin center, go to **Devices** > **Enrollment**, open **Device platform restriction** and then the default restriction **All Users**.'
                "Set **Personally owned** to **Block** for $($open -join ', '). Block a platform completely if you do not use it."
                'For work data on private phones, use app protection policies. Those do not need enrollment.'
                $(if ($open.Count -eq 1) { "To accept a platform on purpose instead, add ``MP.CA.Inv.Device-08|$($open[0])=yyyy-MM-dd`` to ``CAInventory.AcceptedFindings``." } else { "To accept platforms on purpose instead, add one entry per platform to ``CAInventory.AcceptedFindings``, such as ``MP.CA.Inv.Device-08|$($open[0])=yyyy-MM-dd``." })
            ) -WatchOut 'A company device that Intune does not recognize as such is blocked too.' -Link ([ordered]@{ 'Create device platform restrictions' = 'https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions' })
            return Complete-CAInvTest -Passed $false -Summary "The default enrollment restriction lets users enroll personal devices on $($open -join ', ')." -Table $rows -Fact $facts -Expected 'The default restriction blocks personally owned devices, or the whole platform, for Windows, iOS, macOS and Android.' -Evidence $raw -Fix $fix
        }
        if ($unread.Count -gt 0) { throw "The default enrollment restriction did not return a value for $($unread -join ', ')." }
        $allowed = @($rows | Where-Object 'Personal device enrollment' -eq 'Allowed, accepted' | ForEach-Object Platform)
        $text = if ($allowed.Count -gt 0) { "The default enrollment restriction blocks personal devices, except on $($allowed -join ', '), which you accepted." } else { 'The default enrollment restriction blocks personal devices on Windows, iOS, macOS and Android.' }
        Complete-CAInvTest -Passed $true -Summary $text -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "BYOD enrollment restrictions could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
