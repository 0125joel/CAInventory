function Test-MpCAInvEmergency01 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-01',Title='Number of break-glass accounts',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $found = Resolve-CAInvEmergencyAccount
        $accounts = @($found.Accounts)
        $link = [ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' }
        if ($found.Missing.Count -gt 0) {
            $rows = @(
                @($found.Missing | ForEach-Object { [pscustomobject]@{ Account = $_; Status = 'Configured, but does not exist in this tenant' } })
                @($accounts | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Configured emergency account' } })
            )
            $facts = [ordered]@{ 'Other checks' = 'They use only the accounts that exist.' }
            if ($found.ReadError) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $found.ReadError.Exception.Message -Singular 'configured account').Trim() }
            $steps = @(
                "In ``maester-config.json``, correct or remove $(Format-CAInvFixName $found.Missing) in ``CAInventory.EmergencyAccountId`` or ``CAInventory.EmergencyAccountUpn``."
                'Was the account deleted? Restore it in **Entra ID** > **Users** > **Deleted users** within 30 days, or create a new cloud-only account and set it.'
                if ($accounts.Count -lt 2) { 'Make sure at least two emergency accounts exist and are set in these settings.' }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'make every configured emergency account exist in this tenant.' -Steps $steps -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $found.Missing.Count 'configured emergency account') $(if ($found.Missing.Count -eq 1) { 'does' } else { 'do' }) not exist in this tenant. $(Format-CAInvCount $accounts.Count 'configured account') $(if ($accounts.Count -eq 1) { 'does' } else { 'do' }) exist." -Table $rows -Fact $facts -Expected 'Every configured emergency account exists in this tenant, and there are at least two.' -Evidence ([pscustomobject]@{ Missing = @($found.Missing); Accounts = $accounts }) -Fix $fix
        }
        if ($found.ReadError) { throw $found.ReadError }
        $ga = @()
        $provenIds = @()
        $permanentUserIds = @()
        $allUsers = @()
        $notRead = @()
        try {
            $roles = @(Read-CAInvIdentityRole)
            $ga = @($roles | Where-Object { $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator' })
            # A role held through a group counts too. With PIM that membership can be temporary, so it may or may not be a way in.
            $via = $null
            $provenIds = @(Get-CAInvPermanentGlobalAdminId -Roles $roles -UsersOnly -ViaGroup ([ref]$via))
            $permanentUserIds = @(@($provenIds) + @($via.Unproven) | Select-Object -Unique)
            $notRead = @($via.Unread)
            $allUsers = @(Read-CAInvDirectoryUser)
        }
        catch {
            # With accounts in the settings their number decides; the other Global Administrators are only a hint.
            if ($accounts.Count -eq 0 -or -not (Test-CAInvReadError $_)) { throw }
            $notRead = @([string]$_.Exception.Message)
        }
        if ($accounts.Count -eq 0) {
            $held = if ($via.Unproven.Count -gt 0) { 'Global Administrator, directly or through a group' } else { 'a permanent Global Administrator assignment' }
            $names = Resolve-CAInvName -Id $permanentUserIds
            $affected = @($permanentUserIds | ForEach-Object { [pscustomobject]@{ id = $_; displayName = $names[$_] } })
            # An external account (#EXT#) signs in elsewhere, so it is not cloud-only here (Emergency-02).
            # Fewer than two possible accounts proves there are no two emergency accounts. Two or more proves nothing.
            $possibleIds = @($allUsers | Where-Object { $_.id -in $permanentUserIds -and $_.onPremisesSyncEnabled -ne $true -and [string]$_.userPrincipalName -notlike '*#EXT#*' -and $_.accountEnabled -ne $false } | ForEach-Object id)
            $possible = $possibleIds.Count
            $rows = @($permanentUserIds | ForEach-Object {
                $id = $_
                $user = @($allUsers | Where-Object { $_.id -eq $id }) | Select-Object -First 1
                [pscustomobject]@{ Account = $names[$id]; Role = $(if ($id -in $provenIds) { 'Global Administrator (permanent)' } else { 'Global Administrator (through a group)' }); 'Cloud-only' = [bool]($user -and $user.onPremisesSyncEnabled -ne $true -and [string]$user.userPrincipalName -notlike '*#EXT#*'); Enabled = [bool]($user -and $user.accountEnabled -ne $false) }
            })
            $facts = [ordered]@{}
            if ($rows.Count -eq 0) { $facts['Permanent Global Administrators'] = 'No user holds a permanent Global Administrator assignment.' }
            $raw = [pscustomobject]@{ GlobalAdminAssignments = @($ga | Where-Object { $_.principalId -in $permanentUserIds }); Users = @($allUsers | Where-Object { $_.id -in $permanentUserIds }) }
            if ($possible -lt 2 -and $via.Unread.Count -gt 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Group members not read' -Summary 'No emergency accounts are configured, and a group that holds Global Administrator could not be read, so the users who could be one cannot be counted.' -Table $rows -Fact ([ordered]@{ 'Not read' = ($via.Unread -join ' ') }) -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'GroupMember.Read.All')
            }
            if ($possible -ge 2) {
                return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "No emergency accounts are configured, so none can be counted. $(Format-CAInvCount $permanentUserIds.Count 'user') $(if ($permanentUserIds.Count -eq 1) { 'holds' } else { 'hold' }) $held." -Table $rows -Fact $facts -Evidence $raw -Fix (Get-CAInvEmergencyNoneFix)
            }
            $steps = @(
                if ($possible -eq 1) { "Is $(Format-CAInvFixName @($names[$possibleIds[0]])) an emergency account? Then name it in ``CAInventory.EmergencyAccountUpn`` and create one more. Otherwise create two." }
                "Go to **Entra ID** > **Users** and create $(if ($possible -eq 0) { 'two accounts' } else { 'them' }) on your .onmicrosoft.com domain. Do not synchronize from Active Directory."
                'Assign **Global Administrator** permanently: active, not eligible in PIM.'
                'Register a FIDO2 security key for each, and keep it in a safe place that does not depend on one person.'
                'Exclude the accounts from the Conditional Access policies that can block them.'
                'Set them in `CAInventory.EmergencyAccountUpn` in `maester-config.json`.'
            )
            $fix = Format-CAInvFix -Goal 'have two cloud-only emergency accounts, named in the settings.' -Steps $steps -Link $link
            return Complete-CAInvTest -Passed $false -Summary "No two emergency accounts exist: none are configured, and $possible enabled, cloud-only $(if ($possible -eq 1) { 'user holds' } else { 'users hold' }) $held." -Table $rows -Fact $facts -Expected 'At least two cloud-only emergency accounts are named in the emergency account settings.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $timeBound = @($ga | Where-Object { $_.assignmentType -eq 'Assigned' -and -not [string]::IsNullOrEmpty([string]$_.endDateTime) })
        $shortlist = @($allUsers | Where-Object {
            $_.onPremisesSyncEnabled -ne $true -and [string]$_.userPrincipalName -notlike '*#EXT#*' -and $_.id -in $permanentUserIds -and $_.id -notin @($accounts.id)
        })
        $expiringCandidates = @($allUsers | Where-Object {
            $_.onPremisesSyncEnabled -ne $true -and [string]$_.userPrincipalName -notlike '*#EXT#*' -and $_.id -in @($timeBound.principalId) -and $_.id -notin @($accounts.id)
        })
        $facts = [ordered]@{}
        if ($notRead.Count -gt 0) { $facts['Other Global Administrators'] = "Not all of them could be read, so the table can miss some: $($notRead[0])" }
        $evidence = [pscustomobject]@{
            ConfirmedAccounts=$accounts; UnconfirmedCloudOnlyPermanentGa=$shortlist
            CloudOnlyExpiringGa=$expiringCandidates; ExpiringAssignments=$timeBound
        }
        $rows = @(
            @($accounts | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Configured emergency account' } })
            @($shortlist | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = $(if ($_.id -in $provenIds) { 'Cloud-only Global Administrator, permanent, not configured' } else { 'Cloud-only Global Administrator through a group, not configured' }) } })
            @($expiringCandidates | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Cloud-only Global Administrator, assignment expires, not configured' } })
        )
        $affected = @(@($accounts) + @($shortlist) + @($expiringCandidates) | Sort-Object id -Unique | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $count = @($accounts.id | Select-Object -Unique).Count
        if ($count -lt 2) {
            $steps = @(
                if ($shortlist.Count -gt 0) { "Is $(Format-CAInvFixName @($shortlist.userPrincipalName)) a second emergency account? Then add it to ``CAInventory.EmergencyAccountUpn`` and you are done." }
                'Go to **Entra ID** > **Users** and create a cloud-only account on your .onmicrosoft.com domain.'
                'Assign **Global Administrator** permanently: active, not eligible in PIM.'
                'Register a FIDO2 security key for it, and exclude it from the Conditional Access policies that can block it.'
                'Add it to `CAInventory.EmergencyAccountUpn` in `maester-config.json`.'
            )
            $fix = Format-CAInvFix -Goal 'have two cloud-only emergency accounts, named in the settings.' -Steps $steps -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Only $(Format-CAInvCount $count 'emergency account') $(if ($count -eq 1) { 'is' } else { 'are' }) configured. With fewer than two, one locked-out account leaves no way back into the tenant." -Table $rows -Fact $facts -Expected 'At least two cloud-only emergency accounts are named in the emergency account settings.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($shortlist.Count -gt 0 -or $expiringCandidates.Count -gt 0) {
            $other = @($shortlist + $expiringCandidates | Sort-Object id -Unique).Count
            $facts['Next'] = 'Add an account from the table to the settings if it is an emergency account too.'
            return Complete-CAInvTest -Passed $true -Summary "$count emergency accounts are configured and exist in the tenant. $(Format-CAInvCount $other 'other cloud-only account') $(if ($other -eq 1) { 'holds' } else { 'hold' }) Global Administrator." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        Complete-CAInvTest -Passed $true -Summary "$count emergency accounts are configured and exist in the tenant." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account inventory unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'RoleManagement.Read.Directory') }
}
