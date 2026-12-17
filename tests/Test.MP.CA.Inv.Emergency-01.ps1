function Test-MpCAInvEmergency01 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-01',Title='Number of break-glass accounts',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $found = Resolve-CAInvEmergencyAccount
        $accounts = @($found.Accounts)
        if ($found.Missing.Count -gt 0) {
            $rows = @(
                @($found.Missing | ForEach-Object { [pscustomobject]@{ Account = $_; Status = 'Configured, but does not exist in this tenant' } })
                @($accounts | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Configured emergency account' } })
            )
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $found.Missing.Count 'configured emergency account') $(if ($found.Missing.Count -eq 1) { 'does' } else { 'do' }) not exist in this tenant: $($found.Missing -join ', '). $(Format-CAInvCount $accounts.Count 'configured account') $(if ($accounts.Count -eq 1) { 'does' } else { 'do' }) exist.$(if ($found.ReadError) { Format-CAInvUnreadNote -Reasons $found.ReadError.Exception.Message -Singular 'configured account' }) The other checks use only the accounts that exist." -Table $rows -Expected 'Every account in CAInventory.EmergencyAccountId and CAInventory.EmergencyAccountUpn exists in this tenant, and there are at least two.' -Evidence $rows
        }
        if ($found.ReadError) { throw $found.ReadError }
        $roles = @(Read-CAInvIdentityRole)
        $ga = @($roles | Where-Object { $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator' })
        $permanentIds = @(Get-CAInvPermanentGlobalAdminId -Roles $roles)
        if ($accounts.Count -eq 0) {
            $permanentUserIds = @(Get-CAInvPermanentGlobalAdminId -Roles $roles -UsersOnly)
            $names = Resolve-CAInvName -Id $permanentUserIds
            $labels = @($permanentUserIds | ForEach-Object { $names[$_] })
            $found = if ($labels.Count -eq 0) { 'No user holds a permanent Global Administrator assignment.' }
                else { "$(Format-CAInvCount $labels.Count 'user') $(if ($labels.Count -eq 1) { 'holds' } else { 'hold' }) a permanent Global Administrator assignment: $((@($labels | Select-Object -First 5)) -join '; ')$(if ($labels.Count -gt 5) { " and $($labels.Count - 5) more" })." }
            $rows = @($labels | ForEach-Object { [pscustomobject]@{ Account = $_; Role = 'Global Administrator (permanent)' } })
            $affected = @($permanentUserIds | ForEach-Object { [pscustomobject]@{ id = $_; displayName = $names[$_] } })
            # Fewer than two possible accounts proves there are no two emergency accounts. Two or more proves nothing.
            $possible = @(Read-CAInvIdentityUser | Where-Object { $_.id -in $permanentUserIds -and $_.onPremisesSyncEnabled -ne $true -and $_.accountEnabled -ne $false }).Count
            if ($possible -ge 2) {
                return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "No emergency accounts are configured, so none can be counted. $found Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." -Table $rows
            }
            return Complete-CAInvTest -Passed $false -Summary "No emergency accounts are configured, and $(if ($possible -eq 0) { 'no enabled, cloud-only user holds' } else { 'only one enabled, cloud-only user holds' }) a permanent Global Administrator assignment, so there are no two emergency accounts as Microsoft describes them. $found Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." -Table $rows -Expected 'At least two cloud-only emergency accounts are named in CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' -AffectedObjects $affected -AffectedObjectType Users -Evidence @($ga | Where-Object { $_.principalId -in $permanentUserIds })
        }
        $timeBound = @($ga | Where-Object { $_.assignmentType -eq 'Assigned' -and -not [string]::IsNullOrEmpty([string]$_.endDateTime) })
        $users = @(Read-CAInvIdentityUser)
        $shortlist = @($users | Where-Object {
            $_.onPremisesSyncEnabled -ne $true -and $_.id -in $permanentIds -and $_.id -notin @($accounts.id)
        })
        $expiringCandidates = @($users | Where-Object {
            $_.onPremisesSyncEnabled -ne $true -and $_.id -in @($timeBound.principalId)
        })
        $evidence = [pscustomobject]@{
            ConfirmedAccounts=$accounts; UnconfirmedCloudOnlyPermanentGa=$shortlist
            CloudOnlyExpiringGa=$expiringCandidates; ExpiringAssignments=$timeBound
        }
        $rows = @(
            @($accounts | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Configured emergency account' } })
            @($shortlist | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Cloud-only Global Administrator, permanent, not configured' } })
            @($expiringCandidates | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; Status = 'Cloud-only Global Administrator, assignment expires, not configured' } })
        )
        $affected = @(@($accounts) + @($shortlist) + @($expiringCandidates) | Sort-Object id -Unique | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $count = @($accounts.id | Select-Object -Unique).Count
        if ($count -lt 2) {
            return Complete-CAInvTest -Passed $false -Summary "Only $(Format-CAInvCount $count 'emergency account') $(if ($count -eq 1) { 'is' } else { 'are' }) configured. With fewer than two, one locked-out account leaves no way back into the tenant." -Table $rows -Expected 'At least two cloud-only emergency accounts are named in CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        if ($shortlist.Count -gt 0 -or $expiringCandidates.Count -gt 0) {
            $other = @($shortlist + $expiringCandidates | Sort-Object id -Unique).Count
            return Complete-CAInvTest -Passed $true -Summary "$count emergency accounts are configured and exist in the tenant. $(Format-CAInvCount $other 'other cloud-only account') $(if ($other -eq 1) { 'holds' } else { 'hold' }) Global Administrator; add $(if ($other -eq 1) { 'it' } else { 'one' }) to the settings if it is an emergency account too." -Table $rows -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "$count emergency accounts are configured and exist in the tenant." -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account inventory unavailable: $($_.Exception.Message)" }
}
