function Read-CaiArm {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^/')] [string] $Path,
        [Parameter(Mandatory)] [ValidatePattern('^\d{4}-\d{2}-\d{2}(-preview)?$')] [string] $ApiVersion
    )
    $context = Get-AzContext -ErrorAction Stop
    $tenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    if (-not $context -or -not $tenant -or $context.Tenant.Id -ne $tenant) {
        throw 'ARM reads require an Azure context matching CAInventory.TenantId.'
    }
    if ($context.Environment.Name -ne 'AzureCloud') {
        throw 'CAInventory ARM reads currently support the commercial Azure cloud only.'
    }
    if ($Path -match '[?#]' -or $Path.StartsWith('//') -or $Path -match '(^|/)\.\.(/|$)') {
        throw 'ARM paths must be relative resource paths without a query or fragment.'
    }
    $response = Invoke-AzRestMethod -Method GET -Path "${Path}?api-version=$ApiVersion" -ErrorAction Stop
    if ($null -eq $response -or $response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
        throw "ARM could not read '$Path': HTTP $(Get-CaiProperty $response 'StatusCode')."
    }
    if ([string]::IsNullOrWhiteSpace($response.Content)) { throw "ARM returned no content for '$Path'." }
    $result = $response.Content | ConvertFrom-Json -Depth 50 -ErrorAction Stop
    if ((Get-CaiProperty $result 'error') -or (Get-CaiProperty $result 'nextLink')) {
        throw "ARM returned an error or incomplete paginated response for '$Path'."
    }
    $result
}
