function Read-CAInvRegistrationReadiness {
    [CmdletBinding()]
    param()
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
            -MissingGroupIds ([ref]$missingGroups)
        if ($missingGroups.Count -gt 0) { throw 'A role-assigned group could not be resolved; administrator classification is incomplete.' }
        $expanded = foreach ($groupRole in $groupRoles) {
            foreach ($memberId in @($groupMembers[[string]$groupRole.principalId])) {
                [pscustomobject]@{
                    principalId = $memberId; principalType = '#microsoft.graph.user'; principalName = ''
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
    $phish = @('fido2SecurityKey', 'windowsHelloForBusiness', 'passKeyDeviceBound',
        'passKeyDeviceBoundAuthenticator', 'certificateBasedAuthentication', 'x509CertificateMultiFactor')
    foreach ($detail in $details) {
        $type = [string](Get-CAInvProperty $detail 'userType' '')
        if ($type -and $type -ne 'Member') { continue }
        $id = [string](Get-CAInvProperty $detail 'id' '')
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
        $phishCapable = @($methods | Where-Object { $_ -in $phish }).Count -gt 0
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
            NeedsReview = ($capable -and -not $registered) -or ($isAdmin -and -not $phishCapable)
        }
    }
}
