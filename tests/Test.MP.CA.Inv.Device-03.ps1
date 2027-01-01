function Test-MpCAInvDevice03 {
    [MaesterTest(Id='MP.CA.Inv.Device-03',Title='Compliance state of managed devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'DeviceManagementManagedDevices.Read.All', 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        # Beta: v1.0 has no joinType, which tells a hybrid joined device apart.
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,model,joinType,complianceState,lastSyncDateTime,userId' -ApiVersion beta)
        if ($devices.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'No Intune managed devices exist, so there is nothing to list.' -Evidence @() -Fix 'Nothing to fix: this check only lists.' }
        $compliant = @($devices | Where-Object { $_.complianceState -eq 'compliant' })
        $nonCompliant = @($devices | Where-Object { $_.complianceState -ne 'compliant' })
        # Rounded down, so a tenant with one non-compliant device never reads 100 percent.
        $percent = [math]::Floor($compliant.Count * 1000 / $devices.Count) / 10
        $percentText = $percent.ToString([cultureinfo]::InvariantCulture)
        $summary = "$($compliant.Count) of $(Format-CAInvCount $devices.Count 'managed device') ($percentText percent) $(if ($compliant.Count -eq 1 -or $devices.Count -eq 1) { 'is' } else { 'are' }) compliant."
        if ($nonCompliant.Count -eq 0) {
            $rows = @([pscustomobject]@{ 'Compliance state' = 'Compliant'; Devices = $devices.Count })
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -Evidence @($devices | Select-Object -First 500) -Fix 'Nothing to fix: this check only lists.'
        }
        # Policies that block a device that is not compliant: with OR, another control is a way around it.
        # Learn (grant): only Windows supports hybrid join, so next to a compliant device it is a way around it only there.
        $requiring = @(Read-CAInvGraph 'identity/conditionalAccess/policies' | Where-Object {
            # The policy must target resources, by name or by filter, not an authentication context or user actions.
            (Test-CAInvPolicyEnabled $_) -and (Get-CAInvPolicyTarget -Policy $_).Kind -eq 'Apps' -and
                @(Get-CAInvPolicyControl -Policy $_) -contains 'compliantDevice' -and (Test-CAInvPolicyRequiresControl -Policy $_ -Control 'compliantDevice', 'domainJoinedDevice')
        })
        # A policy that applies to nobody blocks no device.
        $nobody = @{}
        $requiring = @($requiring | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_) -ne 'Yes' })
        # Learn (policy-agent-user): agents can meet a compliant-device policy only from a Windows 365 Cloud PC for Agents.
        $agentsOnly = @{}
        $notWindows = @{}
        # What the device filter does for a device that is not compliant; a rule on another property is not known here.
        $filtered = @{}
        foreach ($policy in $requiring) {
            $notWindows[[string]$policy.id] = -not (Test-CAInvPolicyRequiresControl -Policy $policy -Control 'compliantDevice')
            $mode = [string](Get-CAInvProperty $policy 'conditions.devices.deviceFilter.mode' '')
            $match = if ($mode) { Test-CAInvDeviceFilterRule -Rule ([string](Get-CAInvProperty $policy 'conditions.devices.deviceFilter.rule' '')) -Device @{ isCompliant = 'False' } }
            $filtered[[string]$policy.id] = if (-not $mode) { 'In' } elseif ($mode -notin 'include', 'exclude' -or $match -eq 'Unknown') { 'Unknown' } elseif (($match -eq 'True') -eq ($mode -eq 'include')) { 'In' } else { 'Out' }
            $nobody[[string]$policy.id] = Get-CAInvPolicyReachesNobody -Policy $policy -People
            $agentsOnly[[string]$policy.id] = $nobody[[string]$policy.id] -eq 'Yes'
        }
        # Learn (policy scope): a policy for users stops a device only when the user of the device is in its scope. The rule of the coverage checks decides.
        $tenantUsers = if ($requiring.Count -gt 0) { @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,accountEnabled,externalUserState,creationType') } else { @() }
        $audience = @{}
        foreach ($policy in $requiring) { if (-not $agentsOnly[[string]$policy.id]) { $audience[[string]$policy.id] = Get-CAInvPolicyAudience -Policy $policy -TenantUsers $tenantUsers } }
        $recentDays = 30
        $cutoff = [datetimeoffset]::UtcNow.AddDays(-$recentDays)
        $evidence = @($nonCompliant | ForEach-Object {
            $device = $_
            $os = [string](Get-CAInvProperty $device 'operatingSystem' '')
            $platform = if ($os -match '^(?i)windows') { 'windows' } elseif ($os -match '^(?i)(ios|ipados)') { 'iOS' } elseif ($os -match '^(?i)android') { 'android' } elseif ($os -match '^(?i)mac') { 'macOS' } elseif ($os -match '^(?i)linux') { 'linux' } else { 'unknown' }
            $last = Get-CAInvProperty $device 'lastSyncDateTime'
            $parsed = [datetimeoffset]::MinValue
            if ($last -is [datetime]) { $parsed = [datetimeoffset]::new($last.ToUniversalTime()) }
            elseif ($last) { [void][datetimeoffset]::TryParse([string]$last, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed) }
            $inUse = if ($parsed -gt [datetimeoffset]::MinValue) { $parsed -ge $cutoff } else { $null }
            $certain = [System.Collections.Generic.List[object]]::new()
            $perhaps = [System.Collections.Generic.List[object]]::new()
            $roleDoubt = $false
            $noUser = [string](Get-CAInvProperty $device 'userId' '') -eq ''
            $platformDoubt = $false
            $agentDoubt = $false
            $filterDoubt = $false
            $joinDoubt = $false
            $join = [string](Get-CAInvProperty $device 'joinType' '')
            $model = [string](Get-CAInvProperty $device 'model' '')
            foreach ($policy in $requiring) {
                if ($filtered[[string]$policy.id] -eq 'Out') { continue }
                if (-not $agentsOnly[[string]$policy.id]) {
                    # The user of the device is the one the policy is judged for. Without a user, or one that could not be read, it is not known.
                    $owner = [string](Get-CAInvProperty $device 'userId' '')
                    $who = $audience[[string]$policy.id]
                    if (-not $owner) {
                        # Without a user only a policy for all users, with no exclusion, is certain: anyone who signs in there is covered.
                        $everyone = @(Get-CAInvProperty $policy 'conditions.users.includeUsers' @()) -contains 'All' -and
                            @(Get-CAInvProperty $policy 'conditions.users.excludeUsers' @()).Count -eq 0 -and
                            @(Get-CAInvProperty $policy 'conditions.users.excludeGroups' @()).Count -eq 0 -and
                            @(Get-CAInvProperty $policy 'conditions.users.excludeRoles' @()).Count -eq 0 -and
                            -not (Test-CAInvConditionSet (Get-CAInvProperty $policy 'conditions.users.excludeGuestsOrExternalUsers' $null))
                        # A device without an assigned user is normal in Intune: it is only named in a fact, unless such a policy blocks it.
                        if (-not $everyone) { continue }
                    }
                    elseif ($owner -notin @($who.Certain)) {
                        # Unknown whether the user is in scope: the policy is judged as the check judges an unknown user, by platform too.
                        if ($who.Maybe.ContainsKey($owner) -or $owner -in @($who.Tenant) -or $who.Unread) {
                            $inc = @(Get-CAInvProperty $policy 'conditions.platforms.includePlatforms' @())
                            $exc = @(Get-CAInvProperty $policy 'conditions.platforms.excludePlatforms' @())
                            $allPlatforms = $inc.Count -eq 0 -or 'all' -in $inc
                            if ($platform -eq 'unknown' -or (($allPlatforms -or $platform -in $inc) -and $platform -notin $exc)) {
                                $perhaps.Add($policy); $roleDoubt = $true
                                if ($platform -eq 'unknown' -and -not ($allPlatforms -and $exc.Count -eq 0)) { $platformDoubt = $true }
                            }
                        }
                        continue
                    }
                }
                # A hybrid joined Windows device meets this policy; one that is joined or registered in another way does not.
                $orHybrid = $notWindows[[string]$policy.id]
                if ($orHybrid -and $platform -eq 'windows' -and $join -eq 'hybridAzureADJoined') { continue }
                $include = @(Get-CAInvProperty $policy 'conditions.platforms.includePlatforms' @())
                $exclude = @(Get-CAInvProperty $policy 'conditions.platforms.excludePlatforms' @())
                $coversAll = $include.Count -eq 0 -or 'all' -in $include
                if ($agentsOnly[[string]$policy.id]) {
                    # Whether an agent works on the device is not read, so such a policy never proves that the device is blocked.
                    if ((-not $model -or $model -match 'Cloud PC|Windows 365') -and $platform -in 'windows', 'unknown' -and ($coversAll -or 'windows' -in $include) -and 'windows' -notin $exclude) { $perhaps.Add($policy); $agentDoubt = $true }
                }
                elseif ($nobody[[string]$policy.id] -eq 'Unknown') {
                    if ($platform -eq 'unknown' -or (($coversAll -or $platform -in $include) -and $platform -notin $exclude)) {
                        $perhaps.Add($policy)
                        $roleDoubt = $true
                        if ($platform -eq 'unknown' -and -not ($coversAll -and $exclude.Count -eq 0)) { $platformDoubt = $true }
                    }
                }
                elseif ($platform -eq 'unknown') {
                    if ($coversAll -and $exclude.Count -eq 0 -and -not $orHybrid) { $certain.Add($policy) } else { $perhaps.Add($policy); $platformDoubt = $true }
                }
                elseif (($coversAll -or $platform -in $include) -and $platform -notin $exclude) { $certain.Add($policy) }
                if ($orHybrid -and $platform -eq 'windows' -and $join -notin 'azureADJoined', 'azureADRegistered' -and $certain -contains $policy) { [void]$certain.Remove($policy); $perhaps.Add($policy); $joinDoubt = $true }
                if ($filtered[[string]$policy.id] -eq 'Unknown' -and $certain -contains $policy) { [void]$certain.Remove($policy); $perhaps.Add($policy); $filterDoubt = $true }
            }
            # A policy for this platform exists, whoever it reaches: it tells a user outside its scope apart from no policy for the platform.
            # On a platform that is not known only a policy for every platform is certain.
            $platformPolicy = @($requiring | Where-Object {
                $inc = @(Get-CAInvProperty $_ 'conditions.platforms.includePlatforms' @())
                $exc = @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @())
                if ($platform -eq 'unknown') { ($inc.Count -eq 0 -or 'all' -in $inc) -and $exc.Count -eq 0 }
                else { ($inc.Count -eq 0 -or 'all' -in $inc -or $platform -in $inc) -and $platform -notin $exc }
            }).Count -gt 0
            [pscustomobject]@{
                Id = $device.id; Device = $(if ($device.deviceName) { [string]$device.deviceName } else { [string]$device.id })
                Platform = $(if ($os) { $os } else { 'Unknown' }); PlatformKnown = $platform -ne 'unknown'; State = [string](Get-CAInvProperty $device 'complianceState' 'unknown')
                LastSync = $(if ($parsed -gt [datetimeoffset]::MinValue) { $parsed.UtcDateTime.ToString('yyyy-MM-dd') } else { 'Not known' })
                InUse = $inUse; Policies = @($certain | ForEach-Object { $_.displayName }); PossiblePolicies = @($perhaps | ForEach-Object { $_.displayName }); RoleDoubt = $roleDoubt; NoUser = $noUser; PlatformPolicy = $platformPolicy; AgentDoubt = $agentDoubt; PlatformDoubt = $platformDoubt; FilterDoubt = $filterDoubt; JoinDoubt = $joinDoubt
            }
        })
        # Microsoft: noncompliant is blocked, inGracePeriod still has access. The other states do not say which it is.
        $withoutUser = @($evidence | Where-Object NoUser).Count
        $userFact = if ($withoutUser -gt 0) { "$(Format-CAInvCount $withoutUser 'device') has no assigned user. It counts only under a policy for all users without exclusions, because nobody can tell who signs in on it." }
        $blocked = @($evidence | Where-Object { $_.State -eq 'noncompliant' -and $_.InUse -eq $true -and $_.Policies.Count -gt 0 })
        $blockedIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($blocked | ForEach-Object { [string]$_.Id }), [System.StringComparer]::OrdinalIgnoreCase)
        $unclear = @($evidence | Where-Object {
            -not $blockedIds.Contains([string]$_.Id) -and $_.InUse -ne $false -and ($_.Policies.Count + $_.PossiblePolicies.Count) -gt 0 -and $_.State -ne 'inGracePeriod'
        })
        function Get-Device03Reason {
            param($item)
            if ($blockedIds.Contains([string]$item.Id)) { 'Can be blocked' }
            elseif ($item.State -eq 'inGracePeriod') { 'In grace period' }
            elseif ($item.InUse -eq $false) { "Not used in $recentDays days" }
            elseif (($item.Policies.Count + $item.PossiblePolicies.Count) -eq 0) {
                if ($notWindows.Values -contains $true -or $filtered.Values -contains 'Out') { 'No policy blocks it' }
                elseif ($item.PlatformPolicy -and $item.NoUser) { 'Policies for this platform do not cover a device without a user' }
                elseif ($item.PlatformPolicy) { 'Policies for this platform do not cover its user' }
                else { 'No policy for this platform' }
            }
            elseif ($null -eq $item.InUse) { 'Unknown: no last sync date' }
            elseif ($item.State -ne 'noncompliant') { 'Unknown: no decided state' }
            elseif ($item.PlatformDoubt -and $item.Policies.Count -eq 0) { 'Unknown: no platform' }
            elseif ($item.JoinDoubt -and $item.Policies.Count -eq 0) { 'Unknown: no join type' }
            elseif ($item.FilterDoubt -and -not $item.RoleDoubt -and -not $item.AgentDoubt) { 'Unknown: device filter' }
            else { 'Unknown: policy users not judged' }
        }
        $rows = @($evidence | Sort-Object @{ Expression = { -not $blockedIds.Contains([string]$_.Id) } }, State, Device | ForEach-Object {
            [pscustomobject]@{
                Device = $_.Device; Platform = $_.Platform; 'Compliance state' = (Get-Culture).TextInfo.ToTitleCase($_.State)
                'Last sync' = $_.LastSync; Result = Get-Device03Reason $_; 'Blocked by' = $(if ($blockedIds.Contains([string]$_.Id)) { $_.Policies } else { '' })
            }
        })
        $policyRows = @($requiring | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $id = [string]$_.id
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($filtered[$id] -eq 'Out') { 'No, its filter leaves out these devices' } elseif ($agentsOnly[$id]) { 'Accounts of agents only' } elseif ($nobody[$id] -eq 'Unknown') { 'Users not judged' } elseif ($filtered[$id] -eq 'Unknown') { 'Depends on its device filter' } elseif ($notWindows[$id]) { 'Yes, or hybrid joined' } else { 'Yes' }) }
        })
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $requiring); devices = @($evidence) })
        $common = @{ PolicyTable = $policyRows; Table = $rows; MaxRows = 50; Evidence = $raw }
        # Facts stay for every result; the verdict is gone, so the summary says how many devices can be blocked and for how many that is not known.
        $facts = [ordered]@{}
        if ($blocked.Count -gt 0) {
            $affected = @($requiring | Where-Object { $_.displayName -in @($blocked.Policies) })
            $limitNote = Get-CAInvPolicyLimitNote $affected -Allow Platforms
            if ($limitNote) { $facts['Applies to part of the sign-ins'] = $limitNote }
            $summary += " $(Format-CAInvCount $blocked.Count 'device') used in the last $recentDays days can be blocked by a policy that requires a compliant device."
        }
        if ($userFact) { $facts['Devices without a user'] = $userFact }
        if ($unclear.Count -gt 0) {
            $byFilter = @($unclear | Where-Object { $_.FilterDoubt -and $_.Policies.Count -eq 0 })
            $rules = @($requiring | Where-Object { $filtered[[string]$_.id] -eq 'Unknown' -and $_.displayName -in @($byFilter.PossiblePolicies) })
            if ($rules.Count -gt 0) { $facts['Device filter'] = @($rules | ForEach-Object { "$(Format-CAInvFixName $_.displayName) ($(Get-CAInvProperty $_ 'conditions.devices.deviceFilter.mode')): ``$(Get-CAInvProperty $_ 'conditions.devices.deviceFilter.rule')``" }) -join '; ' }
            $roleNotes = @(
                if (@($unclear | Where-Object { $_.RoleDoubt -and $_.Policies.Count -eq 0 }).Count -gt 0) { 'It is not known whether a policy that requires a compliant device applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.' }
                if (@($unclear | Where-Object { $_.AgentDoubt -and $_.Policies.Count -eq 0 }).Count -gt 0) { 'A policy requires a compliant device for the accounts of agents only; whether an agent works on such a device is not read.' }
            )
            if ($roleNotes.Count -gt 0) { $facts['Policy users'] = $roleNotes -join ' ' }
            $summary += " For $(Format-CAInvCount $unclear.Count 'device') it is not known whether a policy blocks $(if ($unclear.Count -eq 1) { 'it' } else { 'them' })."
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Fact $facts -Fix 'Nothing to fix: this check only lists.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-device compliance could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
