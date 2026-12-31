function Test-MpCAInvFoundation07 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-07',Title='Every ''All users'' policy has an exclusion',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $doubt = [System.Collections.Generic.List[string]]::new()
        # Enabled policies for all users that reach the exclusion test: the only ones this check judges.
        $judged = [System.Collections.Generic.List[string]]::new()
        # Directory Synchronization Accounts and On Premises Directory Sync Account.
        $syncRoles = 'd29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0'
        # Why a policy that is on does not count, shown when nothing is exposed.
        $why = @{}
        $exposed = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $kind = (Get-CAInvPolicyTarget -Policy $policy).Kind
            if ($kind -in 'Action', 'Context') { $why[[string]$policy.id] = 'Only a user action or authentication context'; continue }
            if ($kind -eq 'None') { $why[[string]$policy.id] = 'Targets no resource (None)'; continue }
            $clientAppTypes = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.clientAppTypes' -Default @())
            if ($clientAppTypes.Count -gt 0) {
                $legacyOnly = @('exchangeActiveSync','other')
                $modern = @($clientAppTypes | Where-Object { $_ -notin $legacyOnly })
                if ($modern.Count -eq 0) { $why[[string]$policy.id] = 'Only legacy authentication clients'; continue }
            }
            $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            # Guests are no emergency accounts, so leaving them out leaves no way back in.
            $exclusions = @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()) | Where-Object { $_ -and $_ -ne 'GuestsOrExternalUsers' })
            if ($include -notcontains 'All') { $why[[string]$policy.id] = 'Does not include all users'; continue }
            $judged.Add([string]$policy.id)
            if ($exclusions.Count -gt 0) { $why[[string]$policy.id] = 'Excludes users or groups'; continue }
            # An excluded custom role excludes nobody (Microsoft Learn). The roles for directory synchronization are for its own accounts, not for a person.
            $kinds = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ -and $_ -notin $syncRoles } | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId ([string]$_) })
            if ($kinds -contains 'BuiltIn') { $why[[string]$policy.id] = 'Excludes a built-in role'; continue }
            if ($kinds -contains 'Unknown') { $doubt.Add([string]$policy.displayName); continue }
            $policy
        })
        $on = @($policies | Where-Object { $_.state -eq 'enabled' })
        if ($exposed.Count -gt 0) {
            $rows = @($exposed | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            $fix = Format-CAInvFix -Goal "exclude your emergency accounts from $(Format-CAInvFixName @($exposed | Sort-Object displayName | ForEach-Object displayName))." -Steps @(
                'Put your emergency accounts in a group.'
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.'
                'Under **Users** > **Exclude** > **Users and groups**, select that group and save.'
            ) -WatchOut 'Is it deliberate that a policy excludes no emergency account? Then an emergency account must be able to meet it, or a mistake in the policy locks everyone out.' -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            $facts = [ordered]@{}
            # Policies that do leave someone out, only never an emergency account.
            $partly = @($exposed | Where-Object {
                    @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeUsers' -Default @()) -contains 'GuestsOrExternalUsers' -or
                    (Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGuestsOrExternalUsers' -Default $null) -or
                    @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ -in $syncRoles }).Count -gt 0
                })
            if ($partly.Count -gt 0) { $facts['Excluded guests or synchronization'] = "$(Format-CAInvFixName @($partly | Sort-Object displayName | ForEach-Object displayName)) $(if ($partly.Count -eq 1) { 'leaves' } else { 'leave' }) out only guests or the accounts for directory synchronization. An emergency account is neither." }
            $nobody = if ($partly.Count -eq 0) { "$(if ($exposed.Count -eq 1) { 'excludes' } else { 'exclude' }) nobody" } else { "$(if ($exposed.Count -eq 1) { 'excludes' } else { 'exclude' }) nobody who can be an emergency account" }
            if (@($exposed | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ -and $_ -notin $syncRoles }).Count -gt 0 }).Count -gt 0) {
                $facts['Excluded roles'] = 'An excluded custom or deleted role leaves nobody out: exclude users or a group.'
            }
            return Complete-CAInvTest -Passed $false -Fact $facts -Summary "$(Format-CAInvCount $exposed.Count 'policy that is on' 'policies that are on') $(if ($exposed.Count -eq 1) { 'includes' } else { 'include' }) all users and $nobody. One mistake there can lock out every administrator." -Table $rows -Expected 'Every policy that is on for all users excludes at least your emergency accounts, directly or through a group.' -AffectedObjects $exposed -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $exposed) -Fix $fix
        }
        if ($doubt.Count -gt 0) { throw "The role definitions could not be read, so it is not known whether these policies exclude a role that counts: $($doubt -join ', ')." }
        function Get-UncountedRow { @($on | Sort-Object displayName | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Why it does not count' = $why[[string]$_.id] } }) }
        if ($judged.Count -eq 0) { return Complete-CAInvTest -Skipped -NothingToJudge -Summary 'No policy that is on and restricts normal sign-in includes all users, so there is no exclusion to judge.' -Table (Get-UncountedRow) -Evidence @(Get-CAInvPolicyEvidence $on) -Fix 'Nothing to fix.' }
        Complete-CAInvTest -Passed $true -Summary 'No policy that is on and restricts normal sign-in includes all users without an exclusion.' -Table (Get-UncountedRow) -Evidence @(Get-CAInvPolicyEvidence $on) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The policies could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'RoleManagement.Read.Directory') }
}
