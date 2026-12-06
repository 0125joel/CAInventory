function Read-CaiMethodMatrix {
    [CmdletBinding()]
    param()
    $policies = @(Read-CaiGraph 'policies/authenticationMethodsPolicy')
    if ($policies.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
    $policy = $policies[0]
    $configs = @(Get-CaiProperty $policy 'authenticationMethodConfigurations' @())
    if ($configs.Count -eq 0) { throw 'No authentication method configurations were returned.' }
    $strengths = @(Read-CaiGraph 'identity/conditionalAccess/authenticationStrength/policies')
    if ($strengths.Count -eq 0) { throw 'Authentication strengths were not returned.' }
    $users = @(Read-CaiRegistrationReadiness)
    if ($users.Count -eq 0) { throw 'No member registration details were available.' }
    $modes = Read-CaiConfig 'policy-method-mode-map'
    $mapping = Read-CaiConfig 'kql-auth-method-map'
    if (-not $modes.methodModes -or -not $mapping.map) { throw 'The method translation maps are incomplete.' }
    $window = Read-CaiLogWindow
    if ($window.Source -ne 'Log Analytics' -or
        'SignInLogs' -notin @($window.Categories) -or
        'NonInteractiveUserSignInLogs' -notin @($window.Categories)) {
        throw 'A selected diagnostic workspace with interactive and noninteractive sign-in categories is required for measured usage.'
    }
    if (-not (Get-CaiTarget).WorkspaceId) {
        throw 'The workspace must be selected explicitly (CAInventory.WorkspaceId or the CAI.LogAnalytics connection) for the usage query.'
    }
    $days = [int]$window.Effective
    $query = @"
let win = ${days}d;
union
  (SigninLogs | where TimeGenerated >= ago(win) | where ResultType == "0" and UserType =~ "member" | project TimeGenerated, AuthenticationDetails),
  (AADNonInteractiveUserSignInLogs | where TimeGenerated >= ago(win) | where ResultType == "0" and UserType =~ "member" | project TimeGenerated, AuthenticationDetails)
| mv-expand parsed = todynamic(AuthenticationDetails)
| where tostring(parsed.succeeded) == "true"
| extend AuthMethod = tostring(parsed.authenticationMethod)
| where isnotempty(AuthMethod)
| summarize Count = count(), LastUse = max(TimeGenerated) by AuthMethod
"@
    $usage = @(Read-CaiLogAnalytics -Query $query)
    if ($usage.Count -eq 0) { throw 'No authentication method usage rows were returned; zero use cannot be inferred.' }
    $totals = @{}
    $unknown = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $usage) {
        $name = [string](Get-CaiProperty $row 'AuthMethod' '')
        $count = 0
        if (-not $name -or -not [int]::TryParse([string](Get-CaiProperty $row 'Count'), [ref]$count) -or $count -lt 1) {
            throw 'A method usage row has no valid name or count.'
        }
        $entry = $mapping.map.PSObject.Properties[$name]
        if (-not $entry) { $unknown.Add($name); continue }
        $key = [string]$entry.Value
        # An empty mapping marks a known non-method value (for example "Previously satisfied").
        if (-not $key) { continue }
        if (-not $totals.ContainsKey($key)) { $totals[$key] = 0 }
        $totals[$key] += $count
    }
    $combinations = @(foreach ($strength in $strengths) {
        Get-CaiProperty $strength 'allowedCombinations' @()
    })
    if ($combinations.Count -eq 0) { throw 'The authentication strengths have no readable combinations.' }
    $rows = @(foreach ($config in $configs) {
        $type = [string](Get-CaiProperty $config '@odata.type' '')
        $id = if ($type) { $type -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethodConfiguration$', '' }
            else { [string](Get-CaiProperty $config 'id' '') }
        $state = [string](Get-CaiProperty $config 'state' '')
        if (-not $id -or $state -notin @('enabled', 'disabled')) { throw 'A method configuration has no recognized ID or state.' }
        $mode = $modes.methodModes.PSObject.Properties[$id]
        $eligible = $null
        if ($mode) {
            $eligible = $false
            foreach ($combo in $combinations) {
                $atoms = @("$combo".Split(',') | ForEach-Object { $_.Trim() })
                if (@($atoms | Where-Object { $_ -in @($mode.Value) }).Count -gt 0) { $eligible = $true; break }
            }
        }
        $registered = @($users | Where-Object {
            @($_.Methods | Where-Object { "$_" -match [regex]::Escape($id) }).Count -gt 0
        }).Count
        $defaults = @($users | Where-Object { $_.DefaultMethodKnown -and "$($_.DefaultMethod)" -match [regex]::Escape($id) }).Count
        [pscustomobject]@{
            Method=$id; State=$state; RegisteredUsers=$registered; DefaultUsers=$defaults
            StrengthEligible=$eligible
            Observed=$(if ($totals.ContainsKey($id)) { $totals[$id] } elseif ($unknown.Count -eq 0) { 0 } else { $null })
        }
    })
    $configIds = @($rows | ForEach-Object { $_.Method })
    $unmatched = @($totals.Keys | Where-Object { $_ -notin $configIds } | Sort-Object)
    [pscustomobject]@{
        Rows=$rows; UnknownMethods=$unknown.ToArray(); Window=$window
        UnmatchedUsage=@($unmatched | ForEach-Object { [pscustomobject]@{ Method=$_; Observed=$totals[$_] } })
        UsersWithoutPreferredMethodField=@($users | Where-Object { -not $_.DefaultMethodKnown }).Count
        MigrationState=[string](Get-CaiProperty $policy 'policyMigrationState' '')
    }
}
