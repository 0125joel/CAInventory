function Test-MpCAInvDevice08 {
    [MaesterTest(Id='MP.CA.Inv.Device-08',Title='BYOD enrollment restriction',Product='intune',Feature='device-enrollment',Area='devices',ResourceType='Policy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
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
        # Restrictions for groups are shown: they can allow or block what the default does not.
        $other = @($configs | Where-Object { (Get-CAInvProperty $_ '@odata.type' '') -match 'PlatformRestriction' -and $_.id -ne $default[0].id }).Count
        $note = "$(if ($other -gt 0) { " $(Format-CAInvCount $other 'other restriction') for groups can differ from the default and $(if ($other -eq 1) { 'is' } else { 'are' }) not judged." })$($accepted.Note)"
        if ($open.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "The default enrollment restriction lets users enroll personal devices on $($open -join ', ').$(if ($unread.Count -gt 0) { " It did not return a value for $($unread -join ', ')." })$note" -Table $rows -Expected "The default restriction blocks personally owned devices, or the whole platform, for every platform. To accept a platform you allow on purpose, add 'MP.CA.Inv.Device-08|$($open[0])=yyyy-MM-dd' to CAInventory.AcceptedFindings." -Evidence $default
        }
        if ($unread.Count -gt 0) { throw "The default enrollment restriction did not return a value for $($unread -join ', ')." }
        $allowed = @($rows | Where-Object 'Personal device enrollment' -eq 'Allowed, accepted' | ForEach-Object Platform)
        $text = if ($allowed.Count -gt 0) { "The default enrollment restriction blocks personal devices, except on $($allowed -join ', '), which you accepted in CAInventory.AcceptedFindings." } else { 'The default enrollment restriction blocks personal devices on every platform.' }
        Complete-CAInvTest -Passed $true -Summary "$text$note" -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "BYOD enrollment restrictions could not be assessed: $($_.Exception.Message)" }
}
