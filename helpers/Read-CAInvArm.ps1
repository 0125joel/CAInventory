function Read-CAInvArm {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^/')] [string] $Path,
        [Parameter(Mandatory)] [ValidatePattern('^\d{4}-\d{2}-\d{2}(-preview)?$')] [string] $ApiVersion
    )
    $context = try { Get-AzContext -ErrorAction Stop } catch { $null }
    $tenant = [string](Get-CAInvTarget).TenantId
    if (-not $context -or -not $tenant -or $context.Tenant.Id -ne $tenant) {
        # Typed so Complete-CAInvTest reports a failed read, and the fix can name the connection.
        throw [System.Management.Automation.ErrorRecord]::new(
            [System.InvalidOperationException]::new('ARM reads require an Azure context matching CAInventory.TenantId, or the Graph tenant when it is not set.'),
            'CAInvNotConnectedAzure', 'ConnectionError', $null)
    }
    if ($context.Environment.Name -ne 'AzureCloud') {
        throw 'CAInventory ARM reads currently support the commercial Azure cloud only.'
    }
    if ($Path -match '[?#]' -or $Path.StartsWith('//') -or $Path -match '(^|/)\.\.(/|$)') {
        throw 'ARM paths must be relative resource paths without a query or fragment.'
    }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    try { $response = Invoke-AzRestMethod -Method GET -Path "${Path}?api-version=$ApiVersion" -ErrorAction Stop }
    catch {
        Write-CAInvTrace "arm failed $Path seconds=$(Format-CAInvTraceSecond $watch) error=$($_.Exception.Message)"
        throw (ConvertTo-CAInvReadError -ErrorRecord $_)
    }
    Write-CAInvTrace "arm read $Path version=$ApiVersion status=$(Get-CAInvProperty $response 'StatusCode') seconds=$(Format-CAInvTraceSecond $watch)"
    if ($null -eq $response -or $response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
        $status = Get-CAInvProperty $response 'StatusCode'
        $hint = if ($status -eq 404) { ' It was deleted or moved, or this account has no access to it.' } else { '' }
        $code = try { [string](Get-CAInvProperty ($response.Content | ConvertFrom-Json -ErrorAction Stop) 'error.code' '') } catch { '' }
        $failure = [System.InvalidOperationException]::new("ARM could not read '$Path': HTTP $status.$hint")
        $failure.Data['CAInvRead'] = $true
        $failure.Data['CAInvArmStatus'] = $status
        # Azure answers these two only to an account that may look there; without access it answers 403 or
        # SubscriptionNotFound. So only these prove that the resource is gone.
        $failure.Data['CAInvArmGone'] = $status -eq 404 -and $code -in @('ResourceNotFound', 'ResourceGroupNotFound')
        throw $failure
    }
    if ([string]::IsNullOrWhiteSpace($response.Content)) { throw "ARM returned no content for '$Path'." }
    $result = $response.Content | ConvertFrom-Json -Depth 50 -ErrorAction Stop
    if ((Get-CAInvProperty $result 'error') -or (Get-CAInvProperty $result 'nextLink')) {
        throw "ARM returned an error or incomplete paginated response for '$Path'."
    }
    $result
}
