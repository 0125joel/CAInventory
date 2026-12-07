function Read-CAInvGraph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0',
        [string] $Filter,
        [hashtable] $QueryParameters,
        [hashtable] $Headers
    )
    if ($Uri -match '^([a-z]+:|//)' -or $Uri -match '(^|/)\.\.(/|$)') {
        throw 'Only relative Microsoft Graph endpoints are accepted.'
    }
    $expectedTenant = [string](Get-CAInvTarget).TenantId
    if ($expectedTenant) {
        $context = Get-MgContext -ErrorAction Stop
        if (-not $context -or $context.TenantId -ne $expectedTenant) {
            throw 'The connected Graph tenant does not match CAInventory.TenantId.'
        }
    }
    # Filter and query values travel as parameters: a nested $expand value contains '=' and breaks when embedded in the URI.
    $relative = $Uri.TrimStart('/')
    # The v1.0 list of Conditional Access policies leaves out policies that use a setting only beta knows (observed:
    # policies that customize Continuous Access Evaluation), so counts and checks would miss them. Beta returns every
    # policy with the same shape plus the beta-only properties, so policies are always read from beta.
    if ($relative -match '^identity/conditionalAccess/policies(\?|$)') { $ApiVersion = 'beta' }
    # The v1.0 authentication methods policy leaves out some methods (observed: hardware OATH tokens, password and
    # federated identity credentials) and the campaign's enforceRegistrationAfterAllowedSnoozes, so it is read from beta.
    if ($relative -match '^policies/authenticationMethodsPolicy(\?|$)') { $ApiVersion = 'beta' }
    # The compliant network location of Global Secure Access is a beta-only named location type
    # (compliantNetworkNamedLocation), so named locations are read from beta as well.
    if ($relative -match '^identity/conditionalAccess/namedLocations(\?|$)') { $ApiVersion = 'beta' }
    # v1.0 returns a compliance policy of a type it does not know as the bare base type, without @odata.type, so its
    # platform is unknown (observed in a customer tenant; MP.CA.Inv.Device-10 already read beta and saw every type).
    if ($relative -match '^deviceManagement/deviceCompliancePolicies(\?|$)') { $ApiVersion = 'beta' }
    # The cache is only set while MP.CA.Inv.Report-01 runs; the pack module lives for the whole session.
    $cacheKey = $null
    if ($script:CAInvReadCache) {
        $query = if ($QueryParameters) {
            ($QueryParameters.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '&'
        }
        else { '' }
        $cacheKey = 'graph|' + $ApiVersion + '|' + $relative + '|' + $Filter + '|' + $query + '|' + $(if ($Headers) { ($Headers.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ';' })
        if ($script:CAInvReadCache.ContainsKey($cacheKey)) { return $script:CAInvReadCache[$cacheKey] }
    }
    $result = @(
        if ($Headers) {
            # Invoke-MtGraphRequest has no header parameter; page manually so required Prefer headers are sent.
            $base = if ($ApiVersion -eq 'beta') { 'https://graph.microsoft.com/beta/' } else { 'https://graph.microsoft.com/v1.0/' }
            $pairs = @()
            if ($Filter) { $pairs += '$filter=' + [uri]::EscapeDataString($Filter) }
            if ($QueryParameters) { $pairs += @($QueryParameters.GetEnumerator() | ForEach-Object { [uri]::EscapeDataString([string]$_.Key).Replace('%24', '$') + '=' + [uri]::EscapeDataString([string]$_.Value) }) }
            $next = $base + $relative + $(if ($pairs.Count -gt 0) { '?' + ($pairs -join '&') })
            while ($next) {
                $page = Invoke-MgGraphRequest -Method GET -Uri $next -Headers $Headers -OutputType PSObject -ErrorAction Stop
                if ($null -ne $page.PSObject.Properties['value']) { $page.value } else { $page }
                $next = if ($null -ne $page.PSObject.Properties['@odata.nextLink']) { [string]$page.'@odata.nextLink' } else { $null }
            }
        }
        elseif ($Filter -and $QueryParameters) {
            Invoke-MtGraphRequest -RelativeUri $relative -ApiVersion $ApiVersion -Filter $Filter -QueryParameters $QueryParameters -Method GET -DisableBatching -ErrorAction Stop
        }
        elseif ($Filter) {
            Invoke-MtGraphRequest -RelativeUri $relative -ApiVersion $ApiVersion -Filter $Filter -Method GET -DisableBatching -ErrorAction Stop
        }
        elseif ($QueryParameters) {
            Invoke-MtGraphRequest -RelativeUri $relative -ApiVersion $ApiVersion -QueryParameters $QueryParameters -Method GET -DisableBatching -ErrorAction Stop
        }
        else {
            Invoke-MtGraphRequest -RelativeUri $relative -ApiVersion $ApiVersion -Method GET -DisableBatching -ErrorAction Stop
        }
    )
    if ($cacheKey) { $script:CAInvReadCache[$cacheKey] = $result }
    $result
}

function Test-CAInvGraphNotFound {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord)
    $code = [string](Get-CAInvProperty -InputObject $ErrorRecord -Path 'Exception.Response.StatusCode' -Default '')
    return $code -in @('404', 'NotFound')
}

function Get-CAInvProperty {
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $InputObject,
        [Parameter(Mandatory)] [string] $Path,
        [AllowNull()] [object] $Default = $null
    )
    if ($null -eq $InputObject) { return $Default }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Path)) {
            $direct = $InputObject[$Path]
            if ($null -eq $direct) { return $Default }
            return $direct
        }
    }
    else {
        $direct = $InputObject.PSObject.Properties[$Path]
        if ($null -ne $direct) {
            if ($null -eq $direct.Value) { return $Default }
            return $direct.Value
        }
    }
    $value = $InputObject
    $parts = $Path.Split('.')
    for ($index = 0; $index -lt $parts.Count; $index++) {
        if ($null -eq $value) { return $Default }
        $remainder = $parts[$index..($parts.Count - 1)] -join '.'
        if ($value -is [System.Collections.IDictionary]) {
            if ($value.Contains($remainder)) { $value = $value[$remainder]; break }
            if (-not $value.Contains($parts[$index])) { return $Default }
            $value = $value[$parts[$index]]
        }
        else {
            $property = $value.PSObject.Properties[$remainder]
            if ($null -ne $property) { $value = $property.Value; break }
            $property = $value.PSObject.Properties[$parts[$index]]
            if ($null -eq $property) { return $Default }
            $value = $property.Value
        }
    }
    if ($null -eq $value) { return $Default }
    return $value
}

function Read-CAInvConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[a-z0-9-]+$')]
        [string] $Name
    )
    $path = Join-Path $PSScriptRoot "../config/$Name.json"
    Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 50
}

function Get-CAInvLicense {
    [CmdletBinding()]
    param()
    $skus = @(Read-CAInvGraph -Uri 'subscribedSkus')
    if ($skus.Count -eq 0) { throw 'No subscribed SKUs returned; license context is unknown.' }
    $plans = @($skus | ForEach-Object { $_.servicePlans } | ForEach-Object { $_.servicePlanName })
    $map = Read-CAInvConfig -Name 'sku-license-map'
    $capabilities = @{}
    foreach ($capability in $map.capabilities.PSObject.Properties) {
        $capabilities[$capability.Name] = @(
            $capability.Value.servicePlanNames | Where-Object { $_ -in $plans }
        ).Count -gt 0
    }
    return $capabilities
}

function Read-CAInvEmergencyAccount {
    [CmdletBinding()]
    param()
    $identifiers = @(
        @(Get-MtSetting -Name 'CAInventory.EmergencyAccountId' -Default @())
        @(Get-MtSetting -Name 'CAInventory.EmergencyAccountUpn' -Default @())
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique
    $accounts = @{}
    foreach ($identifier in $identifiers) {
        $escaped = [uri]::EscapeDataString([string]$identifier)
        # The default user projection omits accountEnabled and onPremisesSyncEnabled.
        $resolved = @(Read-CAInvGraph -Uri "users/$escaped" -QueryParameters @{ '$select' = 'id,userPrincipalName,displayName,userType,accountEnabled,onPremisesSyncEnabled' })
        if ($resolved.Count -ne 1 -or -not (Get-CAInvProperty $resolved[0] 'id')) {
            throw "The configured emergency account '$identifier' could not be resolved."
        }
        $user = $resolved[0]
        $accounts[[string]$user.id] = $user
    }
    $accounts.Values
}

function Read-CAInvSignIn {
    [CmdletBinding()]
    param()
    $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($days -lt 1 -or $days -gt 90) {
        throw 'CAInventory.LookbackDays must be between 1 and 90.'
    }
    # Five checks read the same sign-in log, and paging through it takes minutes in a busy tenant. Read it once per
    # run and reuse it for the same tenant and window for up to 30 minutes.
    $tenantId = [string](Get-MgContext -ErrorAction SilentlyContinue).TenantId
    $cached = $script:CAInvSignInCache
    if ($cached -and $cached.TenantId -eq $tenantId -and $cached.Days -eq $days -and ([datetime]::UtcNow - $cached.ReadAt) -lt [timespan]::FromMinutes(30)) {
        return $cached.Rows
    }
    $since = [datetimeoffset]::UtcNow.AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    # Only the fields the checks use; the full sign-in object is large. Without the Prefer header Graph returns
    # reportOnly* results as unknownFutureValue.
    $rows = @(Read-CAInvGraph -Uri 'auditLogs/signIns' -Filter "createdDateTime ge $since" -Headers @{ Prefer = 'include-unknown-enum-members' } `
        -QueryParameters @{ '$select' = 'id,createdDateTime,appId,appDisplayName,clientAppUsed,conditionalAccessStatus,appliedConditionalAccessPolicies,status,userId,userPrincipalName' })
    # Stored only after a successful read, so an error never leaves a half-filled cache behind.
    $script:CAInvSignInCache = @{ TenantId = $tenantId; Days = $days; ReadAt = [datetime]::UtcNow; Rows = $rows }
    $rows
}
