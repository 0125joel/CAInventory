function Read-CaiRegistrationReadiness {
    [CmdletBinding()]
    param()
    $details = @(Read-CaiGraph 'reports/authenticationMethods/userRegistrationDetails')
    if ($details.Count -eq 0) { throw 'Registration details returned no users.' }
    $roles = @(Read-CaiIdentityRole -IncludeEligible)
    if ($roles.Count -eq 0) { throw 'Role assignments returned no principals; administrator classification is unknown.' }
    if (@($roles | Where-Object {
        -not $_.principalId -or $_.principalType -notin @('#microsoft.graph.user', '#microsoft.graph.servicePrincipal')
    }).Count -gt 0) {
        throw 'Role assignments contain groups or unresolved principals; administrator classification is incomplete.'
    }
    $sync = @($roles | Where-Object {
        $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' -or
            $_.roleName -eq 'Directory Synchronization Accounts'
    } | ForEach-Object { $_.principalId })
    $admins = @($roles | ForEach-Object { $_.principalId } | Where-Object { $_ } | Sort-Object -Unique)
    $phish = @('fido2SecurityKey', 'windowsHelloForBusiness', 'passKeyDeviceBound',
        'passKeyDeviceBoundAuthenticator', 'certificateBasedAuthentication', 'x509CertificateMultiFactor')
    foreach ($detail in $details) {
        $type = [string](Get-CaiProperty $detail 'userType' '')
        if ($type -and $type -ne 'Member') { continue }
        $id = [string](Get-CaiProperty $detail 'id' '')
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
        $methods = @(Get-CaiProperty $detail 'methodsRegistered' @())
        $isAdmin = $id -in $admins
        $capable = Get-CaiProperty $detail 'isMfaCapable'
        $registered = Get-CaiProperty $detail 'isMfaRegistered'
        $passwordless = Get-CaiProperty $detail 'isPasswordlessCapable'
        if ($capable -isnot [bool] -or $registered -isnot [bool] -or $passwordless -isnot [bool]) {
            throw "Registration capability fields are missing for user '$id'."
        }
        $phishCapable = @($methods | Where-Object { $_ -in $phish }).Count -gt 0
        [pscustomobject]@{
            Id = $id
            UserPrincipalName = Get-CaiProperty $detail 'userPrincipalName' ''
            Methods = $methods
            DefaultMethod = Get-CaiProperty $detail 'userPreferredMethodForSecondaryAuthentication' ''
            IsAdmin = $isAdmin
            MfaCapable = $capable
            MfaRegistered = $registered
            Passwordless = $passwordless
            PhishingResistant = $phishCapable
            NeedsReview = ($capable -and -not $registered) -or ($isAdmin -and -not $phishCapable)
        }
    }
}
