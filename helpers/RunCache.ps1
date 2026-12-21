function Get-CAInvRunToken {
    <#
    .SYNOPSIS
    Returns an object that identifies the current Invoke-Maester run, or $null when there is none.
    .DESCRIPTION
    The pack module and its $script: variables live for the whole PowerShell session, so a cache needs to know
    when a new run starts. Maester's Clear-ModuleVariable, called at the start of every Invoke-Maester, assigns a
    new TestResultDetail hashtable, and Get-MtSession hands out that same object. Its identity therefore tells one
    run from the next; compare it with [object]::ReferenceEquals, never by content.
    #>
    [CmdletBinding()]
    param()
    $session = try { Get-MtSession -ErrorAction Stop } catch { $null }
    if ($session -is [System.Collections.IDictionary] -and $session.Contains('TestResultDetail')) {
        return $session['TestResultDetail']
    }
    $null
}

function Get-CAInvRunStore {
    <#
    .SYNOPSIS
    Returns the hashtable of a named store that lives for the current run and Graph tenant.
    .DESCRIPTION
    The store starts empty again when the run or the tenant changes. Without a run token (outside Maester, or a
    Maester that no longer exposes TestResultDetail) entries live for 30 minutes per tenant, the trade-off the
    sign-in cache also makes. With -RequireToken there is no such fallback and $null is returned instead.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('Graph', 'Verdict', 'RoleHolders', 'Directory', 'SignIn')] [string] $Name,
        [switch] $RequireToken
    )
    $token = Get-CAInvRunToken
    if ($RequireToken -and $null -eq $token) { return $null }
    $tenantId = [string](Get-MgContext -ErrorAction SilentlyContinue).TenantId
    if (-not $script:CAInvRunStores) { $script:CAInvRunStores = @{} }
    $store = $script:CAInvRunStores[$Name]
    $current = $store -and $store.TenantId -eq $tenantId -and $(
        if ($null -ne $token -or $null -ne $store.Token) { [object]::ReferenceEquals($store.Token, $token) }
        else { ([datetime]::UtcNow - $store.CreatedAt) -lt [timespan]::FromMinutes(30) }
    )
    if (-not $current) {
        $store = @{ Token = $token; TenantId = $tenantId; CreatedAt = [datetime]::UtcNow; Entries = @{} }
        $script:CAInvRunStores[$Name] = $store
    }
    $store.Entries
}

function Set-CAInvRunStoreEntry {
    <#
    .SYNOPSIS
    Stores one entry after a long read and, without a run token, starts the 30 minutes of its store again.
    .DESCRIPTION
    Without a token the store can expire while the read is still running; its entry would then be lost at once.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [string] $Key, [Parameter(Mandatory)] [object] $Value)
    $entries = Get-CAInvRunStore -Name $Name
    $entries[$Key] = $Value
    $script:CAInvRunStores[$Name].CreatedAt = [datetime]::UtcNow
}

function Write-CAInvTrace {
    <#
    .SYNOPSIS
    Appends one timestamped line to the trace file named by the CAINV_TRACE environment variable, if it is set.
    .DESCRIPTION
    Diagnostics only, for finding where a long read spends its time. Without CAINV_TRACE nothing is written and
    the behaviour is the same. Parallel runspaces cannot call this function; they write to the same file directly.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Message)
    $path = $env:CAINV_TRACE
    if (-not $path) { return }
    Add-Content -LiteralPath $path -Value ('{0:yyyy-MM-ddTHH:mm:ss.fffZ} {1}' -f [datetime]::UtcNow, $Message)
}

function Get-CAInvCurrentCheckId {
    <#
    .SYNOPSIS
    Returns the CheckId (Auth-07) of the MP.CA.Inv test that is running, or $null.
    .DESCRIPTION
    Complete-CAInvTest is shared by every test and gets no id from it; the native engine knows which test runs.
    Instances of a test family and tests of other packs have a different id and return $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $testId = try { [string][Maester.Engine.MtSession]::GetCurrentTest() } catch { '' }
    if ($testId -match '^MP\.CA\.Inv\.([A-Za-z]+-\d{2})$') { return $Matches[1] }
    $null
}
