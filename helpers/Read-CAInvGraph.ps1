function Read-CAInvGraph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0',
        [string] $Filter,
        [hashtable] $QueryParameters,
        [hashtable] $Headers,
        # Only the first page, for a read that needs a few rows of a large list. Needs -Filter and -QueryParameters, not -Headers.
        [switch] $FirstPage
    )
    if ($Uri -match '^([a-z]+:|//)' -or $Uri -match '(^|/)\.\.(/|$)') {
        throw 'Only relative Microsoft Graph endpoints are accepted.'
    }
    if ($FirstPage -and (-not $Filter -or -not $QueryParameters -or $Headers)) { throw '-FirstPage needs -Filter and -QueryParameters, and no -Headers.' }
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
    # About 45 checks read the full policy list, so it is read once per run and tenant for each combination of query
    # and headers (the Prefer header changes enum values, so those are separate entries). The objects are shared
    # between checks and must be treated as read-only; each call still gets a new array.
    # Any other read is only cached while MP.CA.Inv.Report-01 or a check under a target set runs; the pack module lives for the whole session.
    $isPolicyList = $relative -in @('identity/conditionalAccess/policies')
    # The method policy is read once per run as well (Get-CAInvMethodRegistrationMatrix, Auth-05..07 and the report).
    # Only the cache choice follows this; the policy view transformation stays with the policy list.
    $isRunRead = $isPolicyList -or $relative -match '^(policies/authenticationMethodsPolicy|identity/conditionalAccess/plans)(\?|/|$)'
    # Without this header Graph returns the options that it added later as unknownFutureValue, also ones that this pack knows.
    if ($isPolicyList -and -not $Headers) { $Headers = @{ Prefer = 'include-unknown-enum-members' } }
    Clear-CAInvOwnedReadCache
    if (-not $isRunRead) { Open-CAInvEarlyReadCache }
    $cache = if ($isRunRead) { Get-CAInvRunStore -Name Graph } else { $script:CAInvReadCache }
    $cacheKey = $null
    if ($null -ne $cache) {
        $query = if ($QueryParameters) {
            ($QueryParameters.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '&'
        }
        else { '' }
        $cacheKey = $(if ($FirstPage) { 'graphFirstPage|' } else { 'graph|' }) + $ApiVersion + '|' + $relative + '|' + $Filter + '|' + $query + '|' + $(if ($Headers) { ($Headers.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ';' })
        if ($cache.ContainsKey($cacheKey)) {
            # A failed read is kept for the run too (as a record, never as data): the next check gets the same error without asking Graph again.
            Write-CAInvTrace "graph cached $ApiVersion $relative"
            if ($cache[$cacheKey] -is [hashtable] -and $cache[$cacheKey].ContainsKey('CAInvReadRecord')) { throw $cache[$cacheKey].CAInvReadRecord }
            # Under a target policy set (TargetPolicies.ps1) the checks get a transformed list; the cached objects stay as they are.
            if ($isPolicyList) {
                $view = Get-CAInvActivePolicyView -Policies $cache[$cacheKey]
                $list = if ($view) { ConvertTo-CAInvPolicyView -Policies $cache[$cacheKey] -View $view } else { $cache[$cacheKey] }
                # What a policy sets and this pack does not know is never proof (UnknownSetting.ps1).
                return ConvertTo-CAInvPolicyReading -Policies @($list)
            }
            return $cache[$cacheKey]
        }
    }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    Write-CAInvTrace "graph start $ApiVersion $relative$(if ($Filter) { " filter=$Filter" })"
    try {
        $result = @(
            if ($Headers) {
                # Invoke-MtGraphRequest has no header parameter; page manually so required Prefer headers are sent.
                # An address without a host goes to the cloud that Graph is connected to.
                $base = "/$ApiVersion/"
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
            elseif ($FirstPage) {
                # Without paging Maester returns the response itself instead of its rows.
                $page = Invoke-MtGraphRequest -RelativeUri $relative -ApiVersion $ApiVersion -Filter $Filter -QueryParameters $QueryParameters -Method GET -DisableBatching -DisablePaging -ErrorAction Stop
                if ($null -ne $page -and $null -ne $page.PSObject.Properties['value']) { $page.value } else { $page }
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
    }
    catch {
        Write-CAInvTrace "graph failed $ApiVersion $relative seconds=$(Format-CAInvTraceSecond $watch) error=$($_.Exception.Message)"
        $record = ConvertTo-CAInvReadError -ErrorRecord $_ -GraphUri $relative
        if ($cacheKey) { $cache[$cacheKey] = @{ CAInvReadRecord = $record } }
        throw $record
    }
    Write-CAInvTrace "graph read $ApiVersion $relative rows=$($result.Count) seconds=$(Format-CAInvTraceSecond $watch)"
    # The rules of policy plans are not in the policy list and count like policies, so they belong to it. When they cannot be
    # read, the policies are not known: the list fails as a whole.
    if ($isPolicyList) {
        try { $result = @($result) + @(Read-CAInvPolicyPlanRule) }
        catch {
            if ($cacheKey) { $cache[$cacheKey] = @{ CAInvReadRecord = $_ } }
            throw
        }
    }
    # Stored only after a successful read, so an error never leaves a half-filled cache behind.
    if ($cacheKey) { $cache[$cacheKey] = $result }
    if ($isPolicyList) {
        $view = Get-CAInvActivePolicyView -Policies $result
        $list = if ($view) { ConvertTo-CAInvPolicyView -Policies $result -View $view } else { $result }
        return ConvertTo-CAInvPolicyReading -Policies @($list)
    }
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
    Write-CAInvTrace 'helper Read-CAInvConfig'
    $path = Join-Path $PSScriptRoot "../config/$Name.json"
    Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 50
}

function Get-CAInvLicense {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvLicense'
    $skus = @(Read-CAInvGraph -Uri 'subscribedSkus')
    if ($skus.Count -eq 0) { throw 'No subscribed SKUs returned; license context is unknown.' }
    # Learn: after its end a subscription is first in a grace period (Warning) in which everything still works. A suspended,
    # deleted or locked out subscription gives users no access, so it does not count as a license.
    $usable = @($skus | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'capabilityStatus' -Default '') -notin 'Suspended', 'Deleted', 'LockedOut' })
    $plans = @($usable | ForEach-Object { $_.servicePlans } | ForEach-Object { $_.servicePlanName })
    $map = Read-CAInvConfig -Name 'sku-license-map'
    $capabilities = @{}
    foreach ($capability in $map.capabilities.PSObject.Properties) {
        $capabilities[$capability.Name] = @(
            $capability.Value.servicePlanNames | Where-Object { $_ -in $plans }
        ).Count -gt 0
    }
    return $capabilities
}

function Resolve-CAInvEmergencyAccount {
    <#
    .SYNOPSIS
    Looks up the configured emergency accounts: the ones that exist (Accounts), the entries that do not (Missing), and the first other read error (ReadError).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    Write-CAInvTrace 'helper Resolve-CAInvEmergencyAccount'
    $identifiers = @(
        @(Get-MtSetting -Name 'CAInventory.EmergencyAccountId' -Default @())
        @(Get-MtSetting -Name 'CAInventory.EmergencyAccountUpn' -Default @())
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique
    $accounts = @{}
    $missing = [System.Collections.Generic.List[string]]::new()
    $readError = $null
    foreach ($identifier in $identifiers) {
        $escaped = [uri]::EscapeDataString([string]$identifier)
        # The default user projection omits accountEnabled and onPremisesSyncEnabled.
        try {
            $resolved = @(Read-CAInvGraph -Uri "users/$escaped" -QueryParameters @{ '$select' = 'id,userPrincipalName,displayName,userType,accountEnabled,onPremisesSyncEnabled' })
        } catch {
            if (-not (Test-CAInvGraphNotFound $_)) {
                if (-not $readError) { $readError = $_ }
                continue
            }
            $missing.Add([string]$identifier)
            continue
        }
        if ($resolved.Count -ne 1 -or -not (Get-CAInvProperty $resolved[0] 'id')) {
            throw "The configured emergency account '$identifier' could not be resolved."
        }
        $user = $resolved[0]
        $accounts[[string]$user.id] = $user
    }
    [pscustomobject]@{ Accounts = @($accounts.Values); Missing = $missing.ToArray(); ReadError = $readError }
}

function Read-CAInvEmergencyAccount {
    <#
    .SYNOPSIS
    Returns the configured emergency accounts that exist. MP.CA.Inv.Emergency-01 reports the ones that do not.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvEmergencyAccount'
    $found = Resolve-CAInvEmergencyAccount
    if ($found.ReadError) { throw $found.ReadError }
    # Without this a typo would read as 'no emergency accounts are configured'.
    if ($found.Accounts.Count -eq 0 -and $found.Missing.Count -gt 0) {
        throw "None of the configured emergency accounts exists in this tenant: $($found.Missing -join ', '). Check CAInventory.EmergencyAccountUpn and CAInventory.EmergencyAccountId in maester-config.json."
    }
    $found.Accounts
}
