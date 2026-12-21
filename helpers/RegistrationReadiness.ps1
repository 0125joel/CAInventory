function Read-CAInvRegistrationReadiness {
    [CmdletBinding()]
    param(
        # Package 5: also return guest rows whose id is an administrator (IsGuest = $true).
        [switch] $IncludeGuestAdmin,
        # Package 5: receives the ids of role-holding users that have no row in the registration report.
        [ref] $MissingAdmin
    )
    Write-CAInvTrace 'helper Read-CAInvRegistrationReadiness'
    $details = @(Read-CAInvGraph 'reports/authenticationMethods/userRegistrationDetails')
    if ($details.Count -eq 0) { throw 'Registration details returned no users.' }
    $roles = @(Read-CAInvIdentityRole -IncludeEligible)
    if ($roles.Count -eq 0) { throw 'Role assignments returned no principals; administrator classification is unknown.' }
    $nonUserTypes = @('#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity',
        '#microsoft.graph.agentIdentityBlueprintPrincipal')
    if (@($roles | Where-Object {
        -not $_.principalId -or $_.principalType -notin (@('#microsoft.graph.user', '#microsoft.graph.group') + $nonUserTypes)
    }).Count -gt 0) {
        throw 'Role assignments contain unresolved or unrecognized principal types; administrator classification is incomplete.'
    }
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
                $memberType = if ($type -and $type -ne '#microsoft.graph.user') { $type } else { '#microsoft.graph.user' }
                [pscustomobject]@{
                    principalId = $memberId; principalType = $memberType; principalName = ''
                    roleName = $groupRole.roleName; roleTemplate = $groupRole.roleTemplate
                    assignmentType = $groupRole.assignmentType; endDateTime = $groupRole.endDateTime
                }
            }
        }
        $roles = @(@($roles | Where-Object { $_.principalType -ne '#microsoft.graph.group' }) + @($expanded))
    }
    $sync = @($roles | Where-Object {
        $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or
            $_.roleName -eq 'Directory Synchronization Accounts'
    } | ForEach-Object { $_.principalId })
    $admins = @($roles | ForEach-Object { $_.principalId } | Where-Object { $_ } | Sort-Object -Unique)
    if ($null -ne $MissingAdmin) {
        $rowIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($detail in $details) { [void]$rowIds.Add([string](Get-CAInvProperty $detail 'id' '')) }
        $MissingAdmin.Value = @($roles | Where-Object {
            $_.principalType -eq '#microsoft.graph.user' -and $_.principalId -and
                ([string]$_.principalId -notin $sync) -and -not $rowIds.Contains([string]$_.principalId)
        } | ForEach-Object { [string]$_.principalId } | Sort-Object -Unique)
    }
    # What counts as phishing-resistant is read once. A read error only leaves the users unknown (NotRead), it does not fail the list.
    $phishRule = $null
    $phishRuleError = $null
    try { $phishRule = Read-CAInvPhishingResistantRule }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        $phishRuleError = [string]$_.Exception.Message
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
        if ($id -in $sync) { continue }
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
            Passwordless = $passwordless
            PhishingResistant = $phishCapable
            PhishingResistance = $phishing
            NeedsReview = ($capable -and -not $registered) -or ($isAdmin -and $false -eq $phishCapable)
            IsGuest = $isGuest
        }
    }
}
