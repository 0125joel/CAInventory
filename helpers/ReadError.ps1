function Get-CAInvReadPermission {
    <#
    .SYNOPSIS
    Returns the least privileged read permission of a Graph route, or an empty text when this list does not have it.
    .DESCRIPTION
    Graph answers a refused read with only 'Forbidden'. This list adds the permission to the reason of a skip. It
    holds the routes that need a permission of their own; the values come from the Microsoft Graph permissions data.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Uri)
    $permissions = [ordered]@{
        '^identityGovernance/termsOfUse/agreements'                                   = 'Agreement.Read.All'
        '^identityGovernance/accessReviews'                                           = 'AccessReview.Read.All'
        '^identity/identityProviders'                                                 = 'IdentityProvider.Read.All'
        '^identity/conditionalAccess/authenticationContextClassReferences'            = 'AuthenticationContext.Read.All'
        '^identityProtection/riskyUsers'                                              = 'IdentityRiskyUser.Read.All'
        '^identityProtection/riskyServicePrincipals'                                  = 'IdentityRiskyServicePrincipal.Read.All'
        '^identityProtection/riskDetections'                                          = 'IdentityRiskEvent.Read.All'
        '^networkAccess/'                                                             = 'NetworkAccess.Read.All'
        '^domains/[^/]+/federationConfiguration'                                      = 'Domain-InternalFederation.Read.All'
        '^directory/federationConfigurations'                                         = 'Domain.Read.All'
        '^policies/deviceRegistrationPolicy'                                          = 'Policy.Read.DeviceConfiguration'
        '^reports/authenticationMethods/userRegistrationDetails'                      = 'AuditLog.Read.All'
        '^users/[^/]+/authentication/fido2Methods'                                    = 'UserAuthMethod-Passkey.Read.All'
        '^auditLogs/'                                                                 = 'AuditLog.Read.All'
        '^deviceManagement/managedDevices'                                            = 'DeviceManagementManagedDevices.Read.All'
        '^deviceManagement/deviceCompliancePolicies'                                  = 'DeviceManagementConfiguration.Read.All'
        '^deviceManagement/(deviceEnrollmentConfigurations|mobileThreatDefenseConnectors)' = 'DeviceManagementServiceConfig.Read.All'
        '^deviceAppManagement/(ios|android)ManagedAppProtections'                     = 'DeviceManagementApps.Read.All'
    }
    foreach ($pattern in $permissions.Keys) { if ($Uri -match $pattern) { return $permissions[$pattern] } }
    ''
}

function ConvertTo-CAInvReadError {
    <#
    .SYNOPSIS
    Marks an error as a failed read, so Complete-CAInvTest reports the check as Review required (Investigate). A refused Graph read also gets the route and permission.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param(
        [Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord,
        # The relative Graph route; leave it out for a read that is not Graph.
        [string] $GraphUri
    )
    $exception = $ErrorRecord.Exception
    $status = [string](Get-CAInvProperty -InputObject $exception -Path 'Response.StatusCode' -Default '')
    if ($GraphUri -and ($status -in @('403', 'Forbidden') -or (-not $status -and $exception.Message -match '\bForbidden\b|Authorization_RequestDenied'))) {
        $route = ($GraphUri -split '\?', 2)[0]
        $permission = Get-CAInvReadPermission -Uri $route
        $needs = if ($permission) { "It needs the permission $permission" } else { 'It needs a read permission from the list in maester-pack.json' }
        $message = "Microsoft Graph refused to return '$route' (Forbidden). $needs, an account with a role that may read it, and a tenant with the license for it."
        $refused = [System.UnauthorizedAccessException]::new($message, $exception)
        $refused.Data['CAInvRead'] = $true
        return [System.Management.Automation.ErrorRecord]::new($refused, 'CAInvReadRefused', 'PermissionDenied', $route)
    }
    $exception.Data['CAInvRead'] = $true
    $ErrorRecord
}

function Test-CAInvReadError {
    <#
    .SYNOPSIS
    True when an error means that data could not be read or was incomplete, false for an error in the check itself.
    .DESCRIPTION
    Four sources: a read helper marked it (ConvertTo-CAInvReadError), a connection or log source is missing, it
    carries an HTTP response, or pack code
    threw it as a text (throw '...'), which the pack does only for data or settings it cannot work with.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord)
    $exception = $ErrorRecord.Exception
    if ($exception.Data -and $exception.Data.Contains('CAInvRead')) { return $true }
    # No connection to Azure or Log Analytics, or no workspace with sign-ins: nothing was read.
    if ([string]$ErrorRecord.FullyQualifiedErrorId -match '^CAInv(NotConnected|NoUsageSource)') { return $true }
    if ($null -ne (Get-CAInvProperty -InputObject $exception -Path 'Response' -Default $null)) { return $true }
    $thrown = $ErrorRecord.TargetObject
    $thrown -is [string] -and $exception.GetType() -eq [System.Management.Automation.RuntimeException] -and $ErrorRecord.FullyQualifiedErrorId -eq $thrown
}

function Format-CAInvUnreadNote {
    <#
    .SYNOPSIS
    The sentence a Failed result adds for items that could not be read: they never hide a gap that is proven.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Reasons,
        [Parameter(Mandatory)] [string] $Singular,
        [string] $Plural = "${Singular}s"
    )
    $count = @($Reasons | Where-Object { $_ }).Count
    if ($count -eq 0) { return '' }
    " $(Format-CAInvCount $count "other $Singular" "other $Plural") could not be checked: $(@($Reasons)[0])"
}
