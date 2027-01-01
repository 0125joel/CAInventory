function Get-CAInvSessionLimitFix {
    <#
    .SYNOPSIS
    The How to fix text of MP.CA.Inv.Condition-15 for the session limits that failed.
    .DESCRIPTION
    A limit without coverage has no policy that counts: then the cause is a narrowed policy, a policy that is not on, a
    policy with a wrong value, or no policy at all. A limit with coverage misses users.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object[]] $Control, [AllowNull()] [AllowEmptyCollection()] [object[]] $KeptOutOff)
    Write-CAInvTrace 'helper Get-CAInvSessionLimitFix'
    $link = [ordered]@{ 'Require reauthentication and disable browser persistence' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-persistent-browser' }
    function Get-SettingTable([string[]] $Name) {
        $table = [ordered]@{
            'Users, include'                   = 'All users'
            'Users, exclude'                   = 'Emergency accounts'
            'Target resources'                 = 'All resources'
            'Conditions > Filter for devices'  = 'Include: `device.trustType -ne "ServerAD" -or device.isCompliant -ne True`'
        }
        if ($Name -contains 'Sign-in frequency') { $table['Session > Sign-in frequency'] = 'Periodic reauthentication, 7 days or less' }
        if ($Name -contains 'Browser session') { $table['Session > Persistent browser session'] = 'Never persistent' }
        $table
    }
    $missing = @($Control | Where-Object { -not $_.Coverage })
    $open = @($Control | Where-Object { $_.Coverage })
    # Users are only added to a policy that limits sessions. A policy that keeps unmanaged devices away would block them.
    $perLimit = @(foreach ($item in $open) {
            $session = @(@($item.Own.Proven) + @($item.Together) + @($item.Judge) | Where-Object { $_ -and $_ -in $item.Listed.Policy -and -not (Test-CAInvPolicyKeepsUnmanagedOut $_) })
            foreach ($step in @(Get-CAInvCoverageStep -Coverage $item.Coverage -Policies $session -HasSettings -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory')) {
                if ($step -notlike 'Use **What If***') { [pscustomobject]@{ Limit = $item.Name; Step = $step } }
            }
        })
    # The new policy in the table is for all users and sets every limit that failed, so no user needs a step of their own.
    $needsPolicy = @($perLimit | Where-Object { $_.Step -like '*with the values in the table*' }).Count -gt 0
    if ($needsPolicy) { $perLimit = @($perLimit | Where-Object { $_.Step -like 'First set your emergency accounts*' }) }
    # The same users can need another policy per limit: then a step says which limit it is about.
    $userSteps = @(foreach ($group in @($perLimit | Group-Object Step)) {
            if ($open.Count -gt 1 -and $group.Count -lt $open.Count -and $group.Name -notlike 'First set your emergency accounts*') { "**$($group.Group[0].Limit):** $($group.Name)" } else { $group.Name }
        })
    if ($userSteps.Count -gt 5) { $userSteps = @($userSteps | Select-Object -First 4) + 'Run the test again: it gives the steps for the users that are left.' }
    $userWatch = @(foreach ($item in $open) { Get-CAInvCoverageWatchOut -Coverage $item.Coverage -WithStep })
    $userWatch = @($userWatch | Where-Object { $_ } | Select-Object -Unique -First 2)
    if ($missing.Count -eq 0) {
        if ($needsPolicy) {
            $steps = @(
                $userSteps
                'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                'Leave it in **Report-only**, check **Policy impact**, then set it to **On**.'
            )
            return Format-CAInvFix -Goal 'create one policy that limits sessions on unmanaged devices for all users.' -Steps $steps -Settings (Get-SettingTable @($open | ForEach-Object Name)) -WatchOut $userWatch -Link $link
        }
        $steps = @('Use **What If** for one of the users in the table to see which policies apply now.') + $userSteps
        return Format-CAInvFix -Goal 'limit sessions for the users in the table too.' -Steps $steps -WatchOut $userWatch -Link $link
    }
    $values = @{
        'No, not 7 days or less'   = '**Sign-in frequency** to **Periodic reauthentication** of 7 days or less'
        'No, not never persistent' = '**Persistent browser session** to **Never persistent**'
    }
    # Each missing limit has its own cause: a policy to switch on, a value to correct, or a new policy.
    $ready = [System.Collections.Generic.List[string]]::new()
    $wrong = [System.Collections.Generic.List[object]]::new()
    $left = [System.Collections.Generic.List[string]]::new()
    $create = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $missing) {
        $off = @($item.Own.Off | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow $item.Allow).Count -eq 0 })
        $value = @($item.Listed | Where-Object { $values.ContainsKey([string]$_.Reason) -and (Test-CAInvPolicyEnabled $_.Policy) })
        # A policy with a condition does not count after its value is corrected either, so it stays as it is.
        $partial = @($value | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_.Policy -Allow $item.Allow).Count -gt 0 })
        $value = @($value | Where-Object { $_ -notin $partial })
        $narrowed = @($item.Own.Narrowed) + @($partial | ForEach-Object Policy)
        if ($off.Count -gt 0) { foreach ($policy in $off) { if ([string]$policy.displayName -notin $ready) { $ready.Add([string]$policy.displayName) } } }
        elseif ($narrowed.Count -eq 0 -and $value.Count -gt 0) { foreach ($entry in $value) { $wrong.Add($entry) } }
        else {
            $create.Add($item)
            $unreached = @($item.Listed | Where-Object { $_.Reason -eq 'No, the device filter does not apply to unregistered devices' -and (Test-CAInvPolicyEnabled $_.Policy) } | ForEach-Object Policy)
            foreach ($policy in @($narrowed + $unreached)) { if ([string]$policy.displayName -notin $left) { $left.Add([string]$policy.displayName) } }
        }
    }
    # The users of a limit with coverage need the new policy too, so its table sets that limit as well.
    if ($needsPolicy) { foreach ($item in $open) { $create.Add($item) } }
    $goals = @(
        if ($ready.Count -gt 0) { "switch on $(Format-CAInvFixName $ready)" }
        if ($wrong.Count -gt 0) { "correct the setting of $(Format-CAInvFixName @($wrong | ForEach-Object { $_.Policy.displayName }))" }
        if ($create.Count -gt 0) { "create a policy that limits sessions on unmanaged devices: $(@($create | ForEach-Object Need) -join ' and ')" }
    )
    $steps = [System.Collections.Generic.List[string]]::new()
    # The emergency accounts come first: a new policy for all users has to leave them out.
    foreach ($step in @($userSteps | Where-Object { $_ -like 'First set your emergency accounts*' })) { $steps.Add($step) }
    $userSteps = @($userSteps | Where-Object { $_ -notlike 'First set your emergency accounts*' })
    $steps.Add('Go to **Entra ID** > **Conditional Access** > **Policies**.')
    if ($ready.Count -gt 0) { $steps.Add("Open $(Format-CAInvFixName $ready), check that it includes everyone, use **Policy impact** while it is in **Report-only**, and set it to **On**.") }
    if ($wrong.Count -gt 0) { $steps.Add("Open $(Format-CAInvFixName @($wrong | ForEach-Object { $_.Policy.displayName })) and under **Session** set $(@($wrong.Reason | Select-Object -Unique | ForEach-Object { $values[$_] }) -join ' and ').") }
    $settings = $null
    if ($create.Count -gt 0) {
        if ($left.Count -gt 0) { $steps.Add("Leave $(Format-CAInvFixName $left) as $(if ($left.Count -eq 1) { 'it is: it does' } else { 'they are: they do' }) not cover every sign-in on unmanaged devices.") }
        $steps.Add('Select **New policy** and set the values in the table.')
        $steps.Add('Leave it in **Report-only**, check **Policy impact**, then set it to **On**.')
        $settings = Get-SettingTable @($create | ForEach-Object Name)
        $kept = @($KeptOutOff | Where-Object { $_ } | ForEach-Object { [string]$_.displayName })
        if ($kept.Count -gt 0) { $steps.Add("Would you rather keep unmanaged devices out? $(Format-CAInvFixName $kept) does that once it is on.") }
    }
    # Never leave a step out without saying so.
    $room = [math]::Max(1, 6 - $steps.Count)
    if ($userSteps.Count -gt $room) { $userSteps = @($userSteps | Select-Object -First ($room - 1)) + 'Run the test again: it gives the steps for the users that are left.' }
    foreach ($step in $userSteps) { $steps.Add($step) }
    $watch = @(if ($create.Count -gt 0) { 'The template rule also limits devices that are compliant but not hybrid joined, or the other way around. To limit unmanaged devices only, use `-and` in place of `-or`.' }) + $userWatch
    Format-CAInvFix -Goal "$($goals -join ', and ')." -Steps $steps -Settings $settings -WatchOut $watch -Link $link
}
