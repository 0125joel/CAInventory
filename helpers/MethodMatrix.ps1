function Read-CAInvMethodUsage {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvMethodUsage'
    $window = $null
    try {
        $mapping = Read-CAInvConfig 'kql-auth-method-map'
        if (-not $mapping.map) { throw 'The method translation maps are incomplete.' }
        $window = Read-CAInvLogWindow
        $goneNote = Format-CAInvGoneWorkspaceNote -Window $window
        if ($window.Source -ne 'Log Analytics' -or
            'SignInLogs' -notin @($window.Categories) -or
            'NonInteractiveUserSignInLogs' -notin @($window.Categories)) {
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.InvalidOperationException]::new("A selected diagnostic workspace with interactive and noninteractive sign-in categories is required for measured usage.$(if ($goneNote) { " $goneNote" })"),
                'CAInvNoUsageSource', 'ResourceUnavailable', $null)
        }
        if (-not (Get-CAInvTarget -ResolveWorkspace).WorkspaceId) {
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.InvalidOperationException]::new('The workspace must be selected explicitly (CAInventory.WorkspaceId, the CA.Inv.LogAnalytics connection or the one workspace that receives the Entra sign-in logs) for the usage query.'),
                'CAInvNoUsageSource', 'ResourceUnavailable', $null)
        }
        $days = [int]$window.Effective
        # A succeeded step counts whatever the sign-in's final ResultType: fresh MFA usually sits in a record that
        # ends in an interrupt (50097, 50199, 65001), and the record with ResultType 0 only says "Previously satisfied".
        # A step repeated across the records of one flow counts once.
        $query = @"
let win = ${days}d;
union
  (SigninLogs | where TimeGenerated >= ago(win) | where UserType =~ "member" | project TimeGenerated, CorrelationId, AuthenticationDetails),
  (AADNonInteractiveUserSignInLogs | where TimeGenerated >= ago(win) | where UserType =~ "member" | project TimeGenerated, CorrelationId, AuthenticationDetails)
| mv-expand parsed = todynamic(AuthenticationDetails)
| where tostring(parsed.succeeded) == "true"
| extend AuthMethod = tostring(parsed.authenticationMethod), StepTime = tostring(parsed.authenticationStepDateTime)
| where isnotempty(AuthMethod)
| summarize TimeGenerated = min(TimeGenerated) by CorrelationId, StepTime, AuthMethod
| summarize Count = count(), LastUse = max(TimeGenerated) by AuthMethod
"@
        $usage = @(Read-CAInvLogAnalytics -Query $query)
        if ($usage.Count -eq 0) { throw 'No authentication method usage rows were returned; zero use cannot be inferred.' }
        $totals = @{}
        $unknown = [System.Collections.Generic.List[string]]::new()
        foreach ($row in $usage) {
            $name = [string](Get-CAInvProperty $row 'AuthMethod' '')
            $count = 0
            if (-not $name -or -not [int]::TryParse([string](Get-CAInvProperty $row 'Count'), [ref]$count) -or $count -lt 1) {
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
        @{ Measured = $true; Reason = ''; Window = $window; Totals = $totals; Unknown = $unknown.ToArray() }
    }
    catch {
        @{ Measured = $false; Reason = $_.Exception.Message; Error = $_; Window = $window; Totals = @{}; Unknown = @() }
    }
}

function Get-CAInvMethodRegistrationMatrix {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvMethodRegistrationMatrix'
    $policies = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
    if ($policies.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
    $policy = $policies[0]
    $configs = @(Get-CAInvProperty $policy 'authenticationMethodConfigurations' @())
    if ($configs.Count -eq 0) { throw 'No authentication method configurations were returned.' }
    $strengths = @(Read-CAInvGraph 'identity/conditionalAccess/authenticationStrength/policies')
    if ($strengths.Count -eq 0) { throw 'Authentication strengths were not returned.' }
    $users = @(Read-CAInvRegistrationReadiness)
    if ($users.Count -eq 0) { throw 'No member registration details were available.' }
    $modes = Read-CAInvConfig 'policy-method-mode-map'
    $mapping = Read-CAInvConfig 'kql-auth-method-map'
    if (-not $modes.methodModes -or -not $mapping.map) { throw 'The method translation maps are incomplete.' }
    $combinations = @(foreach ($strength in $strengths) {
        Get-CAInvProperty $strength 'allowedCombinations' @()
    })
    if ($combinations.Count -eq 0) { throw 'The authentication strengths have no readable combinations.' }
    $configEntries = [System.Collections.Generic.List[object]]::new()
    $regTokenToIndices = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[int]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $prefTokenToIndices = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[int]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $fallbackReg = [System.Collections.Generic.List[object]]::new()
    $fallbackPref = [System.Collections.Generic.List[object]]::new()
    $hasRegMap = $null -ne $modes.PSObject.Properties['registeredMethods']
    $hasPrefMap = $null -ne $modes.PSObject.Properties['preferredMethods']

    $methodList = [System.Collections.Generic.List[object]]::new()
    foreach ($config in $configs) {
        $type = [string](Get-CAInvProperty $config '@odata.type' '')
        $id = if ($type) { $type -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethodConfiguration$', '' }
            else { [string](Get-CAInvProperty $config 'id' '') }
        $state = [string](Get-CAInvProperty $config 'state' '')
        if (-not $id -or $state -notin @('enabled', 'disabled')) { throw 'A method configuration has no recognized ID or state.' }
        $methodList.Add([pscustomobject]@{ Id = $id; State = $state })
    }
    # Some methods people sign in with have no row in the methods policy, because they are managed elsewhere:
    # Windows Hello for Business is set up through Intune or Group Policy. They get a row of their own, so their
    # sign-ins and strength eligibility are still shown instead of making the matrix incomplete.
    foreach ($outside in @(Get-CAInvProperty $modes 'outsidePolicy' @())) {
        if (@($methodList | Where-Object { $_.Id -eq [string]$outside }).Count -eq 0) {
            $methodList.Add([pscustomobject]@{ Id = [string]$outside; State = 'managedOutsidePolicy' })
        }
    }

    for ($i = 0; $i -lt $methodList.Count; $i++) {
        $id = $methodList[$i].Id
        $state = $methodList[$i].State
        $mode = $modes.methodModes.PSObject.Properties[$id]
        $eligible = $null
        if ($mode) {
            $eligible = $false
            foreach ($combo in $combinations) {
                $atoms = @("$combo".Split(',') | ForEach-Object { $_.Trim() })
                if (@($atoms | Where-Object { $_ -in @($mode.Value) }).Count -gt 0) { $eligible = $true; break }
            }
        }
        $regMap = if ($hasRegMap) { $modes.registeredMethods.PSObject.Properties[$id] } else { $null }
        $prefMap = if ($hasPrefMap) { $modes.preferredMethods.PSObject.Properties[$id] } else { $null }
        if ($regMap) {
            $seenTokens = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($token in @($regMap.Value)) {
                $key = "$token"
                if (-not $seenTokens.Add($key)) { continue }
                $list = $null
                if (-not $regTokenToIndices.TryGetValue($key, [ref]$list)) {
                    $list = [System.Collections.Generic.List[int]]::new()
                    $regTokenToIndices[$key] = $list
                }
                $list.Add($i)
            }
        }
        else {
            $fallbackReg.Add([pscustomobject]@{ Index = $i; Pattern = [regex]::Escape($id) })
        }
        if ($prefMap) {
            $seenTokens = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($token in @($prefMap.Value)) {
                $key = "$token"
                if (-not $seenTokens.Add($key)) { continue }
                $list = $null
                if (-not $prefTokenToIndices.TryGetValue($key, [ref]$list)) {
                    $list = [System.Collections.Generic.List[int]]::new()
                    $prefTokenToIndices[$key] = $list
                }
                $list.Add($i)
            }
        }
        else {
            $fallbackPref.Add([pscustomobject]@{ Index = $i; Pattern = [regex]::Escape($id) })
        }
        $configEntries.Add([pscustomobject]@{ Id = $id; State = $state; Eligible = $eligible })
    }

    $registeredCounts = [int[]]::new($configEntries.Count)
    $defaultCounts = [int[]]::new($configEntries.Count)
    $regSeenAt = [int[]]::new($configEntries.Count)
    for ($i = 0; $i -lt $regSeenAt.Count; $i++) { $regSeenAt[$i] = -1 }
    $usersWithoutPreferred = 0

    for ($u = 0; $u -lt $users.Count; $u++) {
        $user = $users[$u]
        $methods = @($user.Methods)
        foreach ($method in $methods) {
            $list = $null
            if ($regTokenToIndices.TryGetValue("$method", [ref]$list)) {
                foreach ($idx in $list) {
                    if ($regSeenAt[$idx] -ne $u) {
                        $regSeenAt[$idx] = $u
                        $registeredCounts[$idx]++
                    }
                }
            }
        }
        foreach ($fb in $fallbackReg) {
            foreach ($method in $methods) {
                if ("$method" -match $fb.Pattern) {
                    $registeredCounts[$fb.Index]++
                    break
                }
            }
        }
        if (-not $user.DefaultMethodKnown) {
            $usersWithoutPreferred++
            continue
        }
        $def = "$($user.DefaultMethod)"
        $prefList = $null
        if ($prefTokenToIndices.TryGetValue($def, [ref]$prefList)) {
            foreach ($idx in $prefList) { $defaultCounts[$idx]++ }
        }
        foreach ($fb in $fallbackPref) {
            if ($def -match $fb.Pattern) { $defaultCounts[$fb.Index]++ }
        }
    }

    $rows = @(for ($i = 0; $i -lt $configEntries.Count; $i++) {
        $entry = $configEntries[$i]
        [pscustomobject]@{
            Method=$entry.Id; State=$entry.State; RegisteredUsers=$registeredCounts[$i]; DefaultUsers=$defaultCounts[$i]
            StrengthEligible=$entry.Eligible
        }
    })
    [pscustomobject]@{
        Policy=$policy; Rows=$rows
        UsersWithoutPreferredMethodField=$usersWithoutPreferred
        MigrationState=[string](Get-CAInvProperty $policy 'policyMigrationState' '')
    }
}

function Read-CAInvMethodMatrix {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvMethodMatrix'
    $registration = Get-CAInvMethodRegistrationMatrix
    $usage = Read-CAInvMethodUsage
    if (-not $usage.Measured) { if ($usage.Error) { throw $usage.Error }; throw $usage.Reason }
    $totals = $usage.Totals
    $unknown = @($usage.Unknown)
    $rows = @(foreach ($row in $registration.Rows) {
        [pscustomobject]@{
            Method=$row.Method; State=$row.State; RegisteredUsers=$row.RegisteredUsers; DefaultUsers=$row.DefaultUsers
            StrengthEligible=$row.StrengthEligible
            Observed=$(if ($totals.ContainsKey($row.Method)) { $totals[$row.Method] } elseif ($unknown.Count -eq 0) { 0 } else { $null })
        }
    })
    $configIds = @($rows | ForEach-Object { $_.Method })
    $unmatched = @($totals.Keys | Where-Object { $_ -notin $configIds } | Sort-Object)
    [pscustomobject]@{
        Rows=$rows; UnknownMethods=$unknown; Window=$usage.Window
        UnmatchedUsage=@($unmatched | ForEach-Object { [pscustomobject]@{ Method=$_; Observed=$totals[$_] } })
        UsersWithoutPreferredMethodField=$registration.UsersWithoutPreferredMethodField
        MigrationState=$registration.MigrationState
    }
}

function Get-CAInvMethodLabel {
    # Display name of a method id from the methods policy or the sign-in usage map.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [string] $Method)
    $labels = @{
        fido2 = 'Passkey (FIDO2)'; microsoftauthenticator = 'Microsoft Authenticator'; sms = 'SMS'; voice = 'Voice call'
        email = 'Email one-time code'; temporaryaccesspass = 'Temporary Access Pass'; softwareoath = 'Software OATH token'
        hardwareoath = 'Hardware OATH token'; x509certificate = 'Certificate-based authentication'; qrcodepin = 'QR code'
        password = 'Password'; windowshelloforbusiness = 'Windows Hello for Business'; verifiablecredentials = 'Verifiable credentials'
        federatedidentitycredential = 'Federated identity credential'
    }
    $key = ([string]$Method).ToLowerInvariant()
    if ($labels.ContainsKey($key)) { return $labels[$key] }
    return ([string]$Method) -creplace '([a-z0-9])([A-Z])', '$1 $2'
}

function Get-CAInvMethodStateLabel {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [string] $State)
    switch ($State) {
        'enabled' { 'On' }
        'managedOutsidePolicy' { 'Managed outside the methods policy' }
        default { 'Off' }
    }
}
