function Get-CAInvGuestEvidenceUser {
    <#
    .SYNOPSIS
    The fields that decide the guest type of each user, as Microsoft Graph returned them, for the raw data (at most 500).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $User)
    Write-CAInvTrace 'helper Get-CAInvGuestEvidenceUser'
    $User | Where-Object { $_ } | Select-Object -First 500 -Property id, userPrincipalName, userType, externalUserState, creationType, accountEnabled
}

function Get-CAInvGuestReachUserRow {
    <#
    .SYNOPSIS
    One row per external user that a listed policy reaches: the user, the guest type and the policies.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Reach)
    Write-CAInvTrace 'helper Get-CAInvGuestReachUserRow'
    $users = [ordered]@{}
    $policies = @{}
    foreach ($entry in @($Reach | Where-Object { $_ })) {
        foreach ($user in @($entry.Reached)) {
            $id = [string]$user.id
            if (-not $users.Contains($id)) { $users[$id] = $user; $policies[$id] = [System.Collections.Generic.List[string]]::new() }
            $policies[$id].Add([string]$entry.Policy.displayName)
        }
    }
    foreach ($id in @($users.Keys)) {
        $type = if ((Get-CAInvUserGuestType -User $users[$id]) -eq 'b2bCollaborationMember') { 'Member' } else { 'Guest' }
        [pscustomobject]@{ User = Format-CAInvUserName $users[$id]; Type = $type; Policies = $policies[$id] -join ', ' }
    }
}

function Get-CAInvGuestUnknownFix {
    <#
    .SYNOPSIS
    The How to fix text when it is not known whether a policy applies to some external users.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyCollection()] [string[]] $Reason)
    Write-CAInvTrace 'helper Get-CAInvGuestUnknownFix'
    $steps = [System.Collections.Generic.List[string]]::new()
    if (@($Reason | Where-Object { $_ -like 'tenant *' }).Count -gt 0) {
        $steps.Add('A policy in the table is limited to specific external tenants. Open it under **Entra ID** > **Conditional Access** > **Policies** and check by hand whether these users belong to those tenants.')
        $steps.Add('If they should not get this requirement, exclude **Guest or external users** for all external organizations.')
    }
    if (@($Reason | Where-Object { $_ -notlike 'tenant *' }).Count -gt 0) {
        $steps.Add('Give the account or app that runs Maester these Microsoft Graph permissions: `Group.Read.All`, `RoleManagement.Read.Directory`.')
    }
    $steps.Add('Run the test again.')
    Format-CAInvFix -Goal 'let the check tell which external users the policy reaches.' -Steps $steps
}

function Get-CAInvGuestCoverageRow {
    <#
    .SYNOPSIS
    The user rows of a guest coverage with short reasons, in the columns of the guest type rows.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Coverage)
    Write-CAInvTrace 'helper Get-CAInvGuestCoverageRow'
    foreach ($row in @($Coverage.ShortRows)) {
        $why = [string]$row.Why
        $partly = [string](Get-CAInvProperty -InputObject $row -Path 'Partly covered by' -Default '')
        if ($partly) { $why += "; partly covered by $partly" }
        [pscustomobject]@{ 'Guest type' = $row.'Guest type'; User = $row.User; Result = $row.Result; Why = $why }
    }
}

function Get-CAInvGuestCoverageFact {
    <#
    .SYNOPSIS
    The facts of a guest coverage that fit no table: the count, allowed users, emergency accounts and what was not read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Coverage)
    Write-CAInvTrace 'helper Get-CAInvGuestCoverageFact'
    $facts = [ordered]@{}
    if ($Coverage.Total -gt 0) { $facts['Users'] = $Coverage.Count }
    if ($Coverage.Allowed.Count -gt 0) { $facts['Allowed'] = "$(Format-CAInvCount $Coverage.Allowed.Count 'user') left out: emergency accounts or Directory Synchronization Accounts." }
    if (-not $Coverage.EmergencyConfigured -and $Coverage.Uncovered.Count -gt 0) {
        $facts['Emergency accounts'] = if ($Coverage.CandidatesError) { "None configured, and the Global Administrators could not be read: $($Coverage.CandidatesError)" }
        elseif ($Coverage.MaybeEmergency -gt 0) { "None configured. $(Format-CAInvCount $Coverage.MaybeEmergency 'uncovered user') $(if ($Coverage.MaybeEmergency -eq 1) { 'is a Global Administrator' } else { 'are Global Administrators' })." }
        else { 'None configured.' }
    }
    if ($Coverage.CustomRolePolicies.Count -gt 0) { $facts['Custom role'] = "Conditional Access ignores the custom role in $(Format-CAInvFixName $Coverage.CustomRolePolicies)." }
    if ($Coverage.Unknown.Count -gt 0) { $facts['Not read'] = "For $(Format-CAInvCount $Coverage.Unknown.Count 'user') the column Why says what could not be read." }
    if ($Coverage.Gone.Count -gt 0) { $facts['Deleted groups'] = "$(Format-CAInvCount $Coverage.Gone.Count 'deleted group') in a policy includes and excludes nobody (MP.CA.Inv.Foundation-05)." }
    $open = $Coverage.Uncovered.Count + $Coverage.Unknown.Count + $Coverage.Allowed.Count
    if ($open -gt 50) { $facts['Shown'] = "The table shows the first 50 of $open users." }
    $facts
}

function Get-CAInvGuestMfaPolicyRow {
    <#
    .SYNOPSIS
    The MFA policies that can matter for guests, with why each one counts or not.
    .DESCRIPTION
    -PhoneFree judges for an authentication strength without SMS or voice (-StrengthIds); without it the grant control
    Require multifactor authentication is judged. -Used are policies that cover a user or a guest type. -GuestType are the
    types the check is about: a policy that includes none of them, or excludes all of them, reaches nobody here.
    .OUTPUTS
    Rows (Policy, State, Counted), Policies (the objects behind the rows), Ready (names that only need to be switched
    on) and Narrowed (names that are on but narrowed by something other than a risk condition).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Used,
        [Parameter(Mandatory)] [string[]] $GuestType,
        [switch] $PhoneFree,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $StrengthIds,
        # Policies for only browsers or only apps that count together with one for the other.
        [AllowNull()] [AllowEmptyCollection()] [object[]] $ClientPart
    )
    Write-CAInvTrace 'helper Get-CAInvGuestMfaPolicyRow'
    $rows = [System.Collections.Generic.List[object]]::new()
    $shown = [System.Collections.Generic.List[object]]::new()
    $ready = [System.Collections.Generic.List[string]]::new()
    $narrowed = [System.Collections.Generic.List[string]]::new()
    $usedIds = @($Used | Where-Object { $_ } | ForEach-Object { [string]$_.id })
    foreach ($policy in @($Policies | Where-Object { $_ } | Sort-Object { [string]$_.displayName })) {
        $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
        $strength = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
        $blocks = Test-CAInvPolicyBlocks -Policy $policy
        $isUsed = [string]$policy.id -in $usedIds
        if (-not $isUsed -and -not ($controls -contains 'mfa' -or $strength)) { continue }
        $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
        $types = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')
        $guestPath = $include -contains 'All' -or $include -contains 'GuestsOrExternalUsers' -or ($types -and $types -ne 'none')
        if (-not $isUsed -and -not $guestPath -and @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()).Count -eq 0) { continue }
        $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
        if (-not $isUsed -and $apps.Count -eq 0) { continue }
        $row = Get-CAInvPolicyRow -Policy $policy
        $on = Test-CAInvPolicyEnabled -Policy $policy
        $part = $policy -in @($ClientPart | Where-Object { $_ })
        $limits = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow @(if ($part) { 'ClientApps' }))
        $identity = Get-CAInvPolicyIdentity -Policy $policy
        $excluded = @($identity.Exclude.Guests)
        # Named by guest type only: a group can hold any guest.
        $byType = -not $isUsed -and $include -notcontains 'All' -and $include -notcontains 'GuestsOrExternalUsers' -and @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()).Count -eq 0
        $reasons = @(
            if ($byType -and @($identity.Include.Guests | Where-Object { $_.Type -in $GuestType }).Count -eq 0) { 'does not include these external users' }
            elseif (@($GuestType | Where-Object { -not (Test-CAInvGuestIncluded -Guest ([pscustomobject]@{ Type = $_; Tenants = @() }) -In $excluded) }).Count -eq 0) { 'these external users are excluded' }
            if (-not $on) { $row.State.ToLowerInvariant() }
            if (-not $blocks) {
                if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy)) { if (Test-CAInvPolicyWeakStrength -Policy $policy) { 'the authentication strength is not MFA' } else { 'another control is enough' } }
                elseif ($PhoneFree) {
                    if (-not $strength) { 'Require MFA still allows SMS and voice' }
                    elseif ($strength -notin $StrengthIds) { 'the strength allows SMS or voice' }
                }
                elseif ($controls -notcontains 'mfa') { 'an authentication strength does not count here' }
            }
            if ($apps -notcontains 'All' -or (Get-CAInvPolicyTarget -Policy $policy).LeavesOut) { 'not all resources' }
            if ($limits.Count -gt 0) { "narrowed by $(@($limits | ForEach-Object Label) -join ', ')" }
        )
        if ($guestPath -and $reasons.Count -eq 1 -and -not $on) { $ready.Add([string]$policy.displayName) }
        if ($guestPath -and $on -and $reasons.Count -eq 1 -and $limits.Count -gt 0 -and @($limits | Where-Object { $_.Condition -like '*Risk' }).Count -eq 0) { $narrowed.Add([string]$policy.displayName) }
        $rows.Add([pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($reasons.Count -eq 0) { if ($part) { "Yes, for $(if ('browser' -in @(Get-CAInvProperty $policy 'conditions.clientAppTypes' @())) { 'browsers' } else { 'mobile apps and desktop clients' })" } else { 'Yes' } } else { "No, $($reasons -join '; ')" }) })
        $shown.Add($policy)
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Policies = $shown.ToArray(); Ready = $ready.ToArray(); Narrowed = $narrowed.ToArray() }
}
