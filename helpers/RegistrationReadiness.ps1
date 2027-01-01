function Read-CAInvRegistrationReadiness {
    [CmdletBinding()]
    param(
        # Package 5: also return guest rows whose id is an administrator (IsGuest = $true). Also returns an enabled administrator
        # from another organization that has no registration row (NoRegistrationRow = $true): the account type proves the gap.
        [switch] $IncludeGuestAdmin,
        # Package 5: receives the ids of role-holding users that have no row in the registration report and no proven gap.
        [ref] $MissingAdmin,
        # Receives the user accounts of agents that hold a role (Id, Name, Role). They are left out of the list: Learn says such
        # an account cannot have a password or passkey, so registration says nothing about it.
        [ref] $AgentUser,
        # Receives the ids of disabled accounts that hold a role and have no row: the report never lists a disabled account (Learn).
        [ref] $DisabledAdmin
    )
    Write-CAInvTrace 'helper Read-CAInvRegistrationReadiness'
    $details = @(Read-CAInvGraph 'reports/authenticationMethods/userRegistrationDetails')
    if ($details.Count -eq 0) { throw 'Registration details returned no users.' }
    $roles = @(Read-CAInvIdentityRole -IncludeEligible)
    if ($roles.Count -eq 0) { throw 'Role assignments returned no principals; administrator classification is unknown.' }
    $nonUserTypes = @('#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity',
        '#microsoft.graph.agentIdentityBlueprintPrincipal')
    if (@($roles | Where-Object {
        -not $_.principalId -or $_.principalType -notin (@('#microsoft.graph.user', '#microsoft.graph.group', '#microsoft.graph.agentUser') + $nonUserTypes)
    }).Count -gt 0) {
        throw 'Role assignments contain unresolved or unrecognized principal types; administrator classification is incomplete.'
    }
    # An agent cannot register a method, with or without a role, so no user account of an agent is judged here.
    $agentUsers = Get-CAInvAgentUserId
    # Members of role-assigned groups hold the role too; service and agent principals have no registration row.
    $groupRoles = @($roles | Where-Object { $_.principalType -eq '#microsoft.graph.group' })
    if ($groupRoles.Count -gt 0) {
        $missingGroups = @()
        $groupMembers = Read-CAInvIdentityMembership -GroupIds @($groupRoles | ForEach-Object { $_.principalId }) `
            -MissingGroupIds ([ref]$missingGroups) -WithType
        if ($missingGroups.Count -gt 0) { throw 'A role-assigned group could not be resolved; administrator classification is incomplete.' }
        $expanded = foreach ($groupRole in $groupRoles) {
            foreach ($member in @($groupMembers[[string]$groupRole.principalId])) {
                # Graph names the member type. Only an explicit other type (service principal, device, contact) is not a user;
                # a member whose type is not returned stays a user, so a missing registration row is not hidden.
                $memberId = if ($member -is [string]) { $member } else { [string]$member.id }
                $type = if ($member -is [string]) { '' } else { [string]$member.type }
                $memberType = if ($type -and $type -ne '#microsoft.graph.user') { $type } elseif ($agentUsers.Contains($memberId)) { '#microsoft.graph.agentUser' } else { '#microsoft.graph.user' }
                [pscustomobject]@{
                    principalId = $memberId; principalType = $memberType; principalName = ''
                    roleName = $groupRole.roleName; roleTemplate = $groupRole.roleTemplate
                    assignmentType = $groupRole.assignmentType; endDateTime = $groupRole.endDateTime
                }
            }
        }
        $roles = @(@($roles | Where-Object { $_.principalType -ne '#microsoft.graph.group' }) + @($expanded))
    }
    $agentRoles = @($roles | Where-Object { $_.principalType -eq '#microsoft.graph.agentUser' })
    $agentIds = @($agentRoles | ForEach-Object { [string]$_.principalId } | Sort-Object -Unique)
    $roles = @($roles | Where-Object { $_.principalType -ne '#microsoft.graph.agentUser' })
    if ($null -ne $AgentUser) {
        $AgentUser.Value = @($agentRoles | Group-Object principalId | ForEach-Object {
            [pscustomobject]@{ Id = [string]$_.Name; Name = $(if ($_.Group[0].principalName) { [string]$_.Group[0].principalName } else { [string]$_.Name })
                Role = @($_.Group.roleName | Sort-Object -Unique) -join ', ' }
        })
    }
    $sync = @($roles | Where-Object {
        $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or
            $_.roleName -eq 'Directory Synchronization Accounts'
    } | ForEach-Object { $_.principalId })
    # Learn: that role is for the synchronization service only. An account that also holds another role is an administrator, so it stays in.
    $otherRole = @($roles | Where-Object {
        $_.roleTemplate -ne 'd29b2b05-8046-44ba-8758-1e26182fcf32' -and $_.roleName -ne 'Directory Synchronization Accounts'
    } | ForEach-Object { $_.principalId })
    $sync = @($sync | Where-Object { $_ -notin $otherRole })
    $admins = @($roles | ForEach-Object { $_.principalId } | Where-Object { $_ } | Sort-Object -Unique)
    # What counts as phishing-resistant is read once. A read error only leaves the users unknown (NotRead), it does not fail the list.
    $phishRule = $null
    $phishRuleError = $null
    try { $phishRule = Read-CAInvPhishingResistantRule }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        $phishRuleError = [string]$_.Exception.Message
    }
    $mfaMethods = @((Read-CAInvConfig -Name 'method-strength-map').methods.PSObject.Properties | Where-Object { (Get-CAInvProperty $_.Value 'mfaStrength') -eq $true } | ForEach-Object Name)
    # Which administrators sign in with an account of another organization. Learn: such a user cannot register a passkey
    # here, and a phishing-resistant method counts only when it is used in the home tenant.
    $directory = @{}
    $directoryError = $null
    if ($admins.Count -gt 0) {
        $adminIds = [System.Collections.Generic.HashSet[string]]::new([string[]]$admins, [System.StringComparer]::OrdinalIgnoreCase)
        try { foreach ($user in @(Read-CAInvDirectoryUser)) { if ($adminIds.Contains([string]$user.id)) { $directory[[string]$user.id] = $user } } }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $directoryError = [string]$_.Exception.Message
        }
    }
    # An account is external for sure when its user principal name holds #EXT#. Other marks of an invitation can be left from before a
    # conversion to an internal user, which gives the account a user principal name of this tenant (Learn).
    $isExternalUser = @{}
    foreach ($id in $directory.Keys) {
        $isExternalUser[$id] = (Get-CAInvUserGuestType -User $directory[$id]) -like 'b2b*' -and [string]$directory[$id].userPrincipalName -like '*#EXT#*'
    }
    $rowIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($detail in $details) { [void]$rowIds.Add([string](Get-CAInvProperty $detail 'id' '')) }
    $withoutRow = @($roles | Where-Object {
        $_.principalType -eq '#microsoft.graph.user' -and $_.principalId -and
            ([string]$_.principalId -notin $sync) -and -not $rowIds.Contains([string]$_.principalId)
    } | ForEach-Object { [string]$_.principalId } | Sort-Object -Unique)
    # The report leaves out disabled accounts, so a missing row says nothing about them: they are not missing and no gap.
    $disabledWithoutRow = @($withoutRow | Where-Object { $directory[$_] -and $false -eq $directory[$_].accountEnabled })
    if ($null -ne $DisabledAdmin) { $DisabledAdmin.Value = $disabledWithoutRow }
    $withoutRow = @($withoutRow | Where-Object { $_ -notin $disabledWithoutRow })
    $externalWithoutRow = @(if ($IncludeGuestAdmin) { $withoutRow | Where-Object { $isExternalUser[$_] -and $true -eq $directory[$_].accountEnabled } })
    if ($null -ne $MissingAdmin) { $MissingAdmin.Value = @($withoutRow | Where-Object { $_ -notin $externalWithoutRow }) }
    foreach ($id in $externalWithoutRow) {
        $user = $directory[$id]
        [pscustomobject]@{
            Id = $id
            UserPrincipalName = [string]$user.userPrincipalName
            Methods = @()
            DefaultMethod = $null
            DefaultMethodKnown = $false
            IsAdmin = $true
            MfaCapable = $null
            MfaRegistered = $null
            Allowed = 'Yes'
            Passwordless = $null
            PhishingResistant = $false
            PhishingResistance = [pscustomobject]@{ State = 'No'; Strong = @(); TurnedOff = @(); Rules = @(); UnknownValues = @(); Gaps = @(); Reason = ''; KeyRestrictionsNotChecked = $false }
            NeedsReview = $true
            IsGuest = [string]$user.userType -eq 'Guest'
            GuestType = Get-CAInvUserGuestType -User $user
            IsExternal = $true
            NoRegistrationRow = $true
        }
    }
    foreach ($detail in $details) {
        $type = [string](Get-CAInvProperty $detail 'userType' '')
        $id = [string](Get-CAInvProperty $detail 'id' '')
        $isGuest = $false
        if ($type -and $type -ne 'Member') {
            if (-not ($IncludeGuestAdmin -and $id -and $id -in $admins)) { continue }
            $isGuest = $true
        }
        if (-not $id) { throw 'A registration report row has no user ID.' }
        if ($id -in $sync -or $id -in $agentIds -or $agentUsers.Contains($id)) { continue }
        $methodsKnown = if ($detail -is [System.Collections.IDictionary]) {
            $detail.Contains('methodsRegistered') -and $null -ne $detail['methodsRegistered']
        }
        else {
            $property = $detail.PSObject.Properties['methodsRegistered']
            $null -ne $property -and $null -ne $property.Value
        }
        if (-not $methodsKnown) { throw "Registration methods are missing for user '$id'." }
        $methods = @(Get-CAInvProperty $detail 'methodsRegistered' @())
        $isAdmin = $id -in $admins
        $capable = Get-CAInvProperty $detail 'isMfaCapable'
        $registered = Get-CAInvProperty $detail 'isMfaRegistered'
        $passwordless = Get-CAInvProperty $detail 'isPasswordlessCapable'
        if ($capable -isnot [bool] -or $registered -isnot [bool] -or $passwordless -isnot [bool]) {
            throw "Registration capability fields are missing for user '$id'."
        }
        # A present field (even empty) means no preference is set; an absent field is unknown.
        $preferredKnown = if ($detail -is [System.Collections.IDictionary]) {
            $detail.Contains('userPreferredMethodForSecondaryAuthentication')
        }
        else { $null -ne $detail.PSObject.Properties['userPreferredMethodForSecondaryAuthentication'] }
        # A user without a registered method has no phishing-resistant method, whatever the rule says.
        $phishing = if ($methods.Count -eq 0) {
            [pscustomobject]@{ State = 'No'; Strong = @(); TurnedOff = @(); Rules = @(); UnknownValues = @(); Gaps = @(); Reason = ''; KeyRestrictionsNotChecked = $false }
        }
        elseif ($null -eq $phishRule) {
            [pscustomobject]@{ State = 'NotRead'; Strong = @(); TurnedOff = @(); Rules = @(); UnknownValues = @(); Gaps = @(); Reason = $phishRuleError; KeyRestrictionsNotChecked = $false }
        }
        else { Get-CAInvPhishingResistance -UserId $id -Methods $methods -Rule $phishRule -ReadKeys:$isAdmin }
        $guestType = ''
        $isExternal = $false
        if ($isAdmin) {
            # Without the directory only #EXT# in the user principal name of the row tells an external account apart.
            $rowUpn = [string](Get-CAInvProperty $detail 'userPrincipalName' '')
            if ($directory[$id]) { $guestType = Get-CAInvUserGuestType -User $directory[$id]; $isExternal = $isExternalUser[$id] }
            elseif ($rowUpn -like '*#EXT#*') { $guestType = if ($type -eq 'Guest') { 'b2bCollaborationGuest' } else { 'b2bCollaborationMember' }; $isExternal = $true }
            # A method on the account in this tenant does not count for an external administrator, whatever the rule says.
            if ($isExternal) {
                $phishing = [pscustomobject]@{ State = 'No'; Strong = @(); TurnedOff = @(); Rules = @(); UnknownValues = @(); Gaps = @(); Reason = ''; KeyRestrictionsNotChecked = $false }
            }
            elseif ($guestType -like 'b2b*' -and $phishing.State -eq 'Yes') {
                $phishing = [pscustomobject]@{ State = 'NotRead'; Strong = @(); TurnedOff = @(); Rules = @(); UnknownValues = @(); Gaps = @(); KeyRestrictionsNotChecked = $false
                    Reason = 'The account was invited from another organization, but its user principal name belongs to this tenant. It may have been converted to an internal user, so it is not known whether its method counts here.' }
            }
            elseif ($directoryError -and $phishing.State -eq 'Yes') {
                $phishing = [pscustomobject]@{ State = 'NotRead'; Strong = @(); TurnedOff = @(); Rules = @(); UnknownValues = @(); Gaps = @(); Reason = $directoryError; KeyRestrictionsNotChecked = $false }
            }
        }
        # Learn: capable means that the methods policy allows a registered method. So someone who has a method for MFA and is not capable
        # has none that is allowed. Windows Hello for Business and Platform Credential are not in that policy, so for them it says nothing.
        # Until the migration is complete the legacy settings can still allow the method.
        $allowed = if ($capable -or $phishing.State -eq 'Yes' -or @($methods | Where-Object { $_ -in $mfaMethods }).Count -eq 0 -or @($methods | Where-Object { $_ -in 'windowsHelloForBusiness', 'macOsSecureEnclaveKey' }).Count -gt 0) { 'Yes' }
            elseif ($null -eq $phishRule -or $phishRule.PolicyError) { 'NotRead' }
            elseif ($phishRule.MigrationState -eq 'migrationComplete') { 'No' }
            else { 'Legacy' }
        # Yes is $true, No is $false; NotRead and Investigate stay $null.
        $phishCapable = switch ($phishing.State) { 'Yes' { $true } 'No' { $false } default { $null } }
        [pscustomobject]@{
            Id = $id
            UserPrincipalName = Get-CAInvProperty $detail 'userPrincipalName' ''
            Methods = $methods
            DefaultMethod = if ($preferredKnown) { [string](Get-CAInvProperty $detail 'userPreferredMethodForSecondaryAuthentication' '') } else { $null }
            DefaultMethodKnown = $preferredKnown
            IsAdmin = $isAdmin
            MfaCapable = $capable
            MfaRegistered = $registered
            # Yes, No (no method for MFA is allowed), Legacy (the legacy settings can still allow it) or NotRead.
            Allowed = $allowed
            Passwordless = $passwordless
            PhishingResistant = $phishCapable
            PhishingResistance = $phishing
            NeedsReview = $allowed -eq 'No' -or ($isAdmin -and $false -eq $phishCapable)
            IsGuest = $isGuest
            # Administrators only: '' for a member or when the users were not read, otherwise the type Get-CAInvUserGuestType gives.
            GuestType = $guestType
            IsExternal = [bool]$isExternal
            NoRegistrationRow = $false
        }
    }
}

function Get-CAInvExternalMfaUser {
    # Learn: the registration report leaves out external MFA, so a user with only that method looks unable to do MFA. Read only when
    # the methods policy has an enabled external method, and only for the ids passed in (the users who would otherwise be judged
    # unable to do MFA). Returns a hashtable: id -> $true when a registered external method counts for the user, otherwise $false.
    # A registered externalAuthenticationMethod has a configurationId (Learn), read as the id of an externalAuthenticationMethodConfiguration.
    # It counts only when that configuration is enabled and its includeTargets hold the user (excludeTargets win). The targets are read
    # with the same rule as the other methods (Get-CAInvMethodTargetDecision, groups transitively).
    # -Unread receives id -> reason for a user whose answer is not known (a read error, or a target that could not be read). -Gone
    # receives the ids that Graph no longer knows (404): they are left out. A read error of one user touches that user only.
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [string[]] $UserId = @(),
        [ref] $Unread,
        [ref] $Gone
    )
    Write-CAInvTrace 'helper Get-CAInvExternalMfaUser'
    $found = @{}
    $unknown = @{}
    $removed = [System.Collections.Generic.List[string]]::new()
    try {
        if ($UserId.Count -eq 0) { return $found }
        # A read error throws (Investigate of the caller). A policy that is not returned at all means no external method is known to be on.
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -gt 1) { throw 'Authentication methods policy returned more than one object.' }
        $configs = @(if ($policy.Count -eq 1) { Get-CAInvProperty $policy[0] 'authenticationMethodConfigurations' @() })
        $known = @($configs | Where-Object { [string](Get-CAInvProperty $_ '@odata.type' '') -eq '#microsoft.graph.externalAuthenticationMethodConfiguration' })
        $on = @($known | Where-Object { [string](Get-CAInvProperty $_ 'state' '') -eq 'enabled' })
        foreach ($id in $UserId) {
            # No external method is on for this user, so none can count: the methods of the user are not needed.
            if (@($on | Where-Object { (Get-CAInvMethodTargetDecision -Config $_ -UserId $id).Verdict -ne 'Off' }).Count -eq 0) { $found[$id] = $false; continue }
            try { $methods = @(Read-CAInvGraph "users/$id/authentication/externalAuthenticationMethods") }
            catch {
                if (Test-CAInvGraphNotFound $_) { $removed.Add($id); continue }
                if (-not (Test-CAInvReadError $_)) { throw }
                $status = [string](Get-CAInvProperty -InputObject $_.Exception -Path 'Response.StatusCode' -Default '')
                $unknown[$id] = if ($status -in @('403', 'Forbidden') -or $_.Exception.Message -match 'Forbidden|Authorization_RequestDenied') {
                    'Microsoft Graph refused the external MFA methods of a user (Forbidden). It needs the permission UserAuthenticationMethod.Read.All.'
                } else { "The external MFA methods of a user could not be read: $($_.Exception.Message)" }
                continue
            }
            $found[$id] = $false
            $reasons = [System.Collections.Generic.List[string]]::new()
            foreach ($method in $methods) {
                $configurationId = [string](Get-CAInvProperty $method 'configurationId' '')
                $config = $on | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -eq $configurationId } | Select-Object -First 1
                if (-not $config) {
                    # Off: does not count. In no configuration at all: not known, because Learn does not say in words that the two ids are the same.
                    if (-not $configurationId -or $configurationId -notin @($known | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') })) { $reasons.Add('it belongs to no configuration in the methods policy.') }
                    continue
                }
                $decision = Get-CAInvMethodTargetDecision -Config $config -UserId $id
                if ($decision.Verdict -eq 'Covered') { $found[$id] = $true; break }
                if ($decision.Verdict -eq 'NotRead') { $reasons.Add([string]$decision.Reason) }
            }
            if (-not $found[$id] -and $reasons.Count -gt 0) { $unknown[$id] = "Whether the external MFA method of a user counts could not be decided: $($reasons[0])" }
        }
    }
    finally {
        if ($null -ne $Unread) { $Unread.Value = $unknown }
        if ($null -ne $Gone) { $Gone.Value = $removed.ToArray() }
    }
    foreach ($id in $removed) { $found.Remove($id) }
    foreach ($id in @($unknown.Keys)) { if ($found[$id]) { $unknown.Remove($id) } }
    $found
}
