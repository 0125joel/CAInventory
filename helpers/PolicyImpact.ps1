function Get-CAInvImpactReadHint {
    # Names the permission and license only when Graph refused access; a timeout or throttling has other causes.
    param([string] $Message)
    # The sign-in log already adds the hint to its own error.
    if ($Message -match 'needs AuditLog\.Read\.All') { return '' }
    if ($Message -match '\b40[13]\b|Forbidden|Unauthorized|Authorization_RequestDenied') { ' (needs AuditLog.Read.All and Microsoft Entra ID P1)' } else { '' }
}

function Get-CAInvImpactSetting {
    <#
    .SYNOPSIS
    Reads and checks CAInventory.ImpactLookbackDays (1 to 30) and CAInventory.ImpactBlockThresholdPercent (0 to 100).
    CAInventory.ReportOnlyMinimumDays (1 to 30) falls back to 14 when it is not a whole number in range; Notes then
    says so, for the page to show.
    CAInventory.ImpactGraphOnly (boolean, default false) makes the page read all non-interactive sign-ins from Graph
    and not use Log Analytics. Any other value throws. GraphOnly in the result is that setting as a boolean.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    Write-CAInvTrace 'helper Get-CAInvImpactSetting'
    $days = Get-MtSetting -Name 'CAInventory.ImpactLookbackDays' -Default 14
    $isWhole = ($days -is [int] -or $days -is [long]) -or (($days -is [double] -or $days -is [decimal]) -and [math]::Floor($days) -eq $days)
    if (-not $isWhole -or $days -lt 1 -or $days -gt 30) {
        throw 'CAInventory.ImpactLookbackDays must be a whole number of days between 1 and 30.'
    }
    $threshold = Get-MtSetting -Name 'CAInventory.ImpactBlockThresholdPercent' -Default 10
    $isNumber = $threshold -is [int] -or $threshold -is [long] -or $threshold -is [double] -or $threshold -is [decimal]
    if (-not $isNumber -or $threshold -lt 0 -or $threshold -gt 100) {
        throw 'CAInventory.ImpactBlockThresholdPercent must be a number between 0 and 100.'
    }
    $graphOnly = Get-MtSetting -Name 'CAInventory.ImpactGraphOnly' -Default $false
    if ($graphOnly -isnot [bool]) { throw 'CAInventory.ImpactGraphOnly must be a boolean.' }
    $notes = [System.Collections.Generic.List[string]]::new()
    $minimum = Get-MtSetting -Name 'CAInventory.ReportOnlyMinimumDays' -Default 14
    $isWholeMinimum = ($minimum -is [int] -or $minimum -is [long]) -or (($minimum -is [double] -or $minimum -is [decimal]) -and [math]::Floor($minimum) -eq $minimum)
    if (-not $isWholeMinimum -or $minimum -lt 1 -or $minimum -gt 30) {
        $notes.Add("CAInventory.ReportOnlyMinimumDays is '$minimum', not a whole number of days between 1 and 30, so the default of 14 days is used.")
        $minimum = 14
    }
    [pscustomobject]@{ Days = [int]$days; ThresholdPercent = [double]$threshold; ReportOnlyMinimumDays = [int]$minimum; GraphOnly = [bool]$graphOnly; Notes = [string[]]$notes.ToArray() }
}

function ConvertTo-CAInvUtcDate {
    # A Graph date as UTC [datetime], or $null. Graph PowerShell returns dates as [datetime] or as ISO strings.
    [CmdletBinding()]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc)
    }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $parsed = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.UtcDateTime
    }
    $null
}

function Get-CAInvImpactNotAppliedResult {
    <#
    .SYNOPSIS
    The policy results that mean the policy did not apply to a sign-in, so the impact model skips the entry.
    .DESCRIPTION
    One list for the model and for the Log Analytics query that condenses non-interactive sign-ins: the query drops
    exactly these entries before grouping, so both must agree or the condensed rows would not be lossless.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    # notAppliedAllAppsExclusion and its report-only form: skipped by an enabled all-apps exclusion (Graph beta,
    # appliedConditionalAccessPolicyResult, added October 2026).
    [string[]]@('notApplied', 'reportOnlyNotApplied', 'notEnabled', 'notAppliedAllAppsExclusion', 'reportOnlyNotAppliedAllAppsExclusion')
}

function Get-CAInvPolicyUserSideText {
    # One side (include or exclude) of a policy's user condition as counts: "All users", "3 roles, 2 groups", "Guests".
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [ValidateSet('include', 'exclude')] [string] $Side)
    $users = @(Get-CAInvProperty -InputObject $Policy -Path "conditions.users.$($Side)Users" -Default @() | Where-Object { $_ })
    $groups = @(Get-CAInvProperty -InputObject $Policy -Path "conditions.users.$($Side)Groups" -Default @() | Where-Object { $_ })
    $roles = @(Get-CAInvProperty -InputObject $Policy -Path "conditions.users.$($Side)Roles" -Default @() | Where-Object { $_ })
    $guests = $null -ne (Get-CAInvProperty -InputObject $Policy -Path "conditions.users.$($Side)GuestsOrExternalUsers") -or $users -contains 'GuestsOrExternalUsers'
    $named = @($users | Where-Object { $_ -notin @('All', 'None', 'GuestsOrExternalUsers', 'AllAgentIdUsers') })
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($users -contains 'All') { $parts.Add('All users') }
    if ($named.Count) { $parts.Add((Format-CAInvCount -Count $named.Count -Singular 'user')) }
    if ($roles.Count) { $parts.Add((Format-CAInvCount -Count $roles.Count -Singular 'role')) }
    if ($groups.Count) { $parts.Add((Format-CAInvCount -Count $groups.Count -Singular 'group')) }
    if ($guests) { $parts.Add('Guests') }
    $identity = Get-CAInvPolicyIdentity -Policy $Policy
    $agents = if ($Side -eq 'include') { $identity.Include } else { $identity.Exclude }
    if ($agents.AgentAll) { $parts.Add('All accounts of agents') }
    elseif ($agents.Agents.Count) { $parts.Add((Format-CAInvCount -Count $agents.Agents.Count -Singular 'account of an agent' -Plural 'accounts of agents')) }
    $parts -join ', '
}

function Get-CAInvPolicyTargetText {
    <#
    .SYNOPSIS
    Short text for who a policy targets: "All users", "3 roles, 2 groups", "Guests", "All users except 2 groups".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Policy)
    $servicePrincipals = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientApplications.includeServicePrincipals' -Default @() | Where-Object { $_ })
    if ($servicePrincipals.Count) {
        if ($servicePrincipals -contains 'ServicePrincipalsInMyTenant') { return 'All workload identities' }
        return Format-CAInvCount -Count $servicePrincipals.Count -Singular 'workload identity' -Plural 'workload identities'
    }
    $include = Get-CAInvPolicyUserSideText -Policy $Policy -Side include
    if (-not $include) { $include = 'No users' }
    $exclude = Get-CAInvPolicyUserSideText -Policy $Policy -Side exclude
    if ($exclude) { return "$include except $exclude" }
    $include
}

function Get-CAInvPolicyRequiresText {
    <#
    .SYNOPSIS
    Short text for what a policy requires: its grant controls with their operator, then its session controls.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Policy)
    $names = @{
        block = 'Block'; mfa = 'MFA'; compliantDevice = 'Compliant device'; domainJoinedDevice = 'Hybrid joined device'
        approvedApplication = 'Approved client app'; compliantApplication = 'App protection policy'; passwordChange = 'Password change'
    }
    $grant = [System.Collections.Generic.List[string]]::new()
    foreach ($control in @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ })) {
        $grant.Add($(if ($names.ContainsKey([string]$control)) { $names[[string]$control] } else { [string]$control }))
    }
    $strength = Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength'
    if ($strength) {
        $strengthName = [string](Get-CAInvProperty -InputObject $strength -Path 'displayName' -Default '')
        $grant.Add('Strength: ' + $(if ($strengthName) { $strengthName } else { [string](Get-CAInvProperty -InputObject $strength -Path 'id' -Default 'unknown') }))
    }
    if (@(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.termsOfUse' -Default @() | Where-Object { $_ }).Count) { $grant.Add('Terms of use') }
    foreach ($factor in @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.customAuthenticationFactors' -Default @() | Where-Object { $_ })) { $grant.Add([string]$factor) }
    $operator = if ([string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default 'AND') -eq 'OR') { ' or ' } else { ' and ' }

    $session = [System.Collections.Generic.List[string]]::new()
    $sessionControls = Get-CAInvProperty -InputObject $Policy -Path 'sessionControls'
    if ($sessionControls) {
        if ([bool](Get-CAInvProperty -InputObject $sessionControls -Path 'signInFrequency.isEnabled' -Default $false)) {
            $interval = [string](Get-CAInvProperty -InputObject $sessionControls -Path 'signInFrequency.frequencyInterval' -Default '')
            if ($interval -eq 'everyTime') { $session.Add('sign-in every time') }
            else {
                $value = Get-CAInvProperty -InputObject $sessionControls -Path 'signInFrequency.value'
                $unit = [string](Get-CAInvProperty -InputObject $sessionControls -Path 'signInFrequency.type' -Default '')
                $session.Add('sign-in frequency' + $(if ($null -ne $value -and $unit) { " $value $unit" } else { '' }))
            }
        }
        if ([bool](Get-CAInvProperty -InputObject $sessionControls -Path 'persistentBrowser.isEnabled' -Default $false)) {
            $session.Add('persistent browser ' + [string](Get-CAInvProperty -InputObject $sessionControls -Path 'persistentBrowser.mode' -Default ''))
        }
        if ([bool](Get-CAInvProperty -InputObject $sessionControls -Path 'applicationEnforcedRestrictions.isEnabled' -Default $false)) { $session.Add('app enforced restrictions') }
        if ([bool](Get-CAInvProperty -InputObject $sessionControls -Path 'cloudAppSecurity.isEnabled' -Default $false)) { $session.Add('Defender for Cloud Apps') }
        if ([bool](Get-CAInvProperty -InputObject $sessionControls -Path 'secureSignInSession.isEnabled' -Default $false)) { $session.Add('token protection') }
        $cae = [string](Get-CAInvProperty -InputObject $sessionControls -Path 'continuousAccessEvaluation.mode' -Default '')
        if ($cae) { $session.Add("CAE $cae") }
        if ([bool](Get-CAInvProperty -InputObject $sessionControls -Path 'disableResilienceDefaults' -Default $false)) { $session.Add('resilience defaults off') }
    }
    $parts = @()
    if ($grant.Count) { $parts += ($grant -join $operator) }
    if ($session.Count) { $parts += ('Session: ' + ($session -join ', ')) }
    if (-not $parts) { return 'Nothing' }
    $parts -join '; '
}

function Get-CAInvTokenProtectionCode {
    # The signInSessionStatusCode of a sign-in, or $null.
    param([AllowNull()] [object] $Row)
    $details = if ($null -ne $Row) { $Row.tokenProtectionStatusDetails } else { $null }
    if ($null -eq $details) { return $null }
    $code = $details.signInSessionStatusCode
    if ($null -eq $code -or [string]$code -eq '') { return $null }
    [int]$code
}

function Test-CAInvTokenProtectionSelfFix {
    <#
    .SYNOPSIS
    True when the sign-in is unbound for a reason the user fixes with a one-time device registration upgrade:
    1004 (macOS), or 1003 on macOS or iOS. On Windows 1003 is an unsupported registration type (Learn,
    deployment-guide-token-protection-windows and -web-apps), which the user cannot fix by signing in again.
    #>
    param([AllowNull()] [object] $Row)
    $code = Get-CAInvTokenProtectionCode -Row $Row
    if ($code -eq 1004) { return $true }
    if ($code -ne 1003) { return $false }
    [string]$Row.deviceDetail.operatingSystem -match '^(mac ?os|os ?x|ios|ipados)'
}

function Get-CAInvTokenProtectionReason {
    # Learn's description of an unbound sign-in session status code, or '' when there is none.
    param([AllowNull()] [object] $Row)
    $code = Get-CAInvTokenProtectionCode -Row $Row
    $text = switch ($code) {
        1002 { 'no Microsoft Entra device state; the device must be registered or joined' }
        1003 { if (Test-CAInvTokenProtectionSelfFix -Row $Row) { 'legacy device registration; the user upgrades it once at the next sign-in' } else { 'device registration type not supported for token protection, or not registered with fresh credentials' } }
        1004 { 'device registration not hardware-backed; the user upgrades it once at the next sign-in' }
        1005 { 'unspecified reason; investigate with the correlation ID' }
        1006 { 'OS version not supported' }
        1007 { 'not hardware-backed and the user is not the registered device owner' }
        1008 { 'the client does not use an authentication broker (WAM or the SSO extension)' }
        default { '' }
    }
    if ($text) { "Token not bound to the device ($code): $text" } else { '' }
}

function Test-CAInvPolicyAppProtectionReportOnly {
    <#
    .SYNOPSIS
    True when a report-only policy requires an app protection policy (grant compliantApplication). Microsoft Learn
    (policy-all-users-approved-app-or-app-protection) states that the sign-in log can show Report-only: Failure for
    it because the control is not run in report-only, while the sign-in is not blocked once the policy is On.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    if ([string](Get-CAInvProperty -InputObject $Policy -Path 'state' -Default '') -ne 'enabledForReportingButNotEnforced') { return $false }
    @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) -contains 'compliantApplication'
}

function Test-CAInvPolicyCertificatePrompt {
    <#
    .SYNOPSIS
    True when a report-only policy that requires a compliant device applies to macOS, iOS or
    Android. Microsoft Learn (concept-conditional-access-report-only) warns that users on those platforms can then
    get a certificate prompt, although the policy is not enforced.
    .DESCRIPTION
    A platform applies when it is included (or 'all' is, or there is no platform condition) and not excluded.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    if ([string](Get-CAInvProperty -InputObject $Policy -Path 'state' -Default '') -ne 'enabledForReportingButNotEnforced') { return $false }
    $controls = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @())
    # Learn warns for policies that require a compliant device, not for hybrid joined.
    if ($controls -notcontains 'compliantDevice') { return $false }
    $include = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.platforms.includePlatforms' -Default @() | Where-Object { $_ })
    $exclude = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.platforms.excludePlatforms' -Default @() | Where-Object { $_ })
    foreach ($platform in 'macOS', 'iOS', 'android') {
        $included = $include.Count -eq 0 -or $include -contains 'all' -or $include -contains $platform
        if ($included -and $exclude -notcontains $platform -and $exclude -notcontains 'all') { return $true }
    }
    $false
}

function Get-CAInvImpactReason {
    <#
    .SYNOPSIS
    A short, honest reason for one sign-in's result under one policy. Only says what the data shows.
    .DESCRIPTION
    An enforced block (failure) uses the failure reason from the log. A report-only result has no reason in the
    log, so it is derived from the policy's grant controls and the sign-in: a device condition is only named when
    the sign-in's device details show it was not met. When more than one control could be the cause, all are
    named. Session-only policies name the session controls that applied.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [AllowNull()] [string] $Result,
        [AllowNull()] [object] $Row,
        [AllowNull()] [object] $Entry,
        [Parameter(Mandatory)] [object] $Feature
    )
    if ($Kind -eq 'unknown') { return "Entra reported '$Result' for this policy; the outcome is not known." }
    if ($Feature.TokenOnly) {
        $tokenReason = Get-CAInvTokenProtectionReason -Row $Row
        if ($tokenReason) { return $tokenReason }
    }
    $grantFromLog = @($Entry.enforcedGrantControls | Where-Object { $_ })
    if ($Result -eq 'failure') {
        $failure = [string]$Row.status.failureReason
        if ($failure -and $failure -ne 'Other.') { return $failure }
        if ($grantFromLog.Count) { return 'Not met: ' + ($grantFromLog -join ', ') }
        return ''
    }
    $controls = $Feature.Controls
    if ($controls -contains 'block') {
        $text = 'Blocked by the policy conditions'
        $country = [string]$Row.location.countryOrRegion
        if ($Feature.UsesLocation -and $country) { $text += " (sign-in from $country)" }
        return $text
    }
    $proven = [System.Collections.Generic.List[string]]::new()
    $possible = [System.Collections.Generic.List[string]]::new()
    $device = $Row.deviceDetail
    if ($controls -contains 'compliantDevice') {
        if ($null -eq $device) { $possible.Add('Compliant device not proven in this session') }
        elseif ($device.isCompliant -ne $true) { $proven.Add('Device not compliant') }
    }
    if ($controls -contains 'domainJoinedDevice') {
        if ($null -eq $device) { $possible.Add('Hybrid joined device not proven in this session') }
        elseif ([string]$device.trustType -ne 'Hybrid Azure AD joined') { $proven.Add('Device not hybrid joined') }
    }
    if ($controls -contains 'approvedApplication' -or $controls -contains 'compliantApplication') { $possible.Add('No app protection policy or approved client app') }
    if ($controls -contains 'mfa' -or $Feature.HasStrength) { $possible.Add('MFA or authentication strength not met in this session') }
    if ($Feature.HasTerms) { $possible.Add('Terms of use not accepted') }
    if ($controls -contains 'passwordChange') { $possible.Add('Password change required') }

    if ($Feature.Operator -eq 'OR') {
        $all = @($proven) + @($possible)
        if ($all.Count -eq 1) { return $all[0] }
        if ($all.Count -gt 1) { return 'None of the alternatives met: ' + ($all -join '; ') }
    }
    else {
        if ($proven.Count) { return $proven -join '; ' }
        if ($possible.Count -eq 1) { return $possible[0] }
        if ($possible.Count -gt 1) { return 'One or more not met: ' + ($possible -join '; ') }
    }
    $sessionFromLog = @($Entry.enforcedSessionControls | Where-Object { $_ })
    if ($sessionFromLog.Count) { return 'Session control: ' + ($sessionFromLog -join ', ') }
    if ($grantFromLog.Count) { return 'Not met: ' + ($grantFromLog -join ', ') }
    ''
}

function Get-CAInvPolicyImpact {
    <#
    .SYNOPSIS
    Builds the Policy impact model: per policy in scope, who it blocked (On) or would block or prompt (Report-only).
    .DESCRIPTION
    -InteractiveRows come from the run's interactive sign-in cache, which covers CAInventory.LookbackDays, so only
    rows from the last -WindowDays count. -NonInteractiveRows are read for the window already.
    Rows can number 200,000 or more. They are read once: each row's applied policies are bucketed by policy id
    (only ids in scope), with no per-policy filtering over all rows. Per-sign-in work beyond a hash lookup is
    only done for sign-ins with impact.
    A result that is not a known value (observed: notEnoughInformationReporting) is 'unknown': never counted as
    passed and never dropped.
    -TargetSet (Resolve-CAInvTargetPolicySet) fills Scope; the caller fills Window.ReadSeconds and AvailableFrom.

    A row can stand for several identical sign-ins (the Graph reader and Log Analytics both condense them, see
    SignInLog.ps1 and SignInLogAnalytics.ps1): CAInvSignInCount is then the number of sign-ins and createdDateTime
    the newest of them, and every per-sign-in counter adds that weight. CAInvHadPolicies says the sign-ins listed
    policies although the Log Analytics row kept only the applied ones. A row without a count weighs 1.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $InteractiveRows,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $NonInteractiveRows,
        [Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $WindowDays,
        [ValidateRange(0, 100)] [double] $BlockThresholdPercent = 10,
        [ValidateRange(1, 30)] [int] $ReportOnlyMinimumDays = 14,
        [AllowNull()] [object] $TargetSet,
        [datetime] $Now = [datetime]::UtcNow
    )
    Write-CAInvTrace 'helper Get-CAInvPolicyImpact'
    $Now = [datetime]::SpecifyKind($Now, [System.DateTimeKind]::Utc)
    $from = $Now.AddDays(-$WindowDays)
    $policyList = @($Policies | Where-Object { $null -ne $_ })

    # Policy facts that every sign-in needs, computed once.
    $buckets = @{}
    foreach ($policy in $policyList) {
        $id = [string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')
        if (-not $id -or $buckets.ContainsKey($id)) { continue }
        $buckets[$id] = @{
            Evaluated = 0; BlockSignIns = 0; Unknown = 0; Users = @{}
            ReportOnly = [string](Get-CAInvProperty -InputObject $policy -Path 'state' -Default '') -eq 'enabledForReportingButNotEnforced'
            Feature   = [pscustomobject]@{
                Controls     = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
                Operator     = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND')
                HasStrength  = $null -ne (Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength')
                HasTerms     = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.termsOfUse' -Default @() | Where-Object { $_ }).Count -gt 0
                UsesLocation = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.includeLocations' -Default @() | Where-Object { $_ }).Count -gt 0
                # Token protection is the only control: then a failure is the token protection result.
                TokenOnly    = [bool](Get-CAInvProperty -InputObject $policy -Path 'sessionControls.secureSignInSession.isEnabled' -Default $false) -and
                    @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ }).Count -eq 0 -and
                    $null -eq (Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength') -and
                    @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.termsOfUse' -Default @() | Where-Object { $_ }).Count -eq 0
            }
        }
    }

    # Result values. Anything that is in none of these sets is unknown.
    $notApplied = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-CAInvImpactNotAppliedResult), [System.StringComparer]::Ordinal)
    $passed = [System.Collections.Generic.HashSet[string]]::new([string[]]@('success', 'reportOnlySuccess'), [System.StringComparer]::Ordinal)
    $kindOf = @{ failure = 'block'; reportOnlyFailure = 'block'; reportOnlyInterrupted = 'prompt' }
    # AADSTS 50072 and 50074 (MFA registration or MFA interrupt), 50076 and 50079 (MFA or MFA registration
    # required): the sign-in stops for a user step and is logged again once the step is done.
    $interruptCodes = [System.Collections.Generic.HashSet[int]]::new([int[]]@(50072, 50074, 50076, 50079))

    $interactiveCount = 0
    $nonInteractiveCount = 0
    $sawApplied = $false
    $invariant = [cultureinfo]::InvariantCulture
    $assumeUtc = [System.Globalization.DateTimeStyles]::AssumeUniversal
    foreach ($source in @(@{ Rows = $InteractiveRows; Interactive = $true }, @{ Rows = $NonInteractiveRows; Interactive = $false })) {
        $isInteractive = $source.Interactive
        if ($null -eq $source.Rows) { continue }
        foreach ($row in $source.Rows) {
            if ($null -eq $row) { continue }
            # Number of sign-ins this row stands for: 1 for a row without a count, the group size for a condensed row.
            $weight = 1
            $count = $row.CAInvSignInCount
            if ($null -ne $count) { $weight = [int]$count }
            $when = $null
            if ($isInteractive) {
                # Inline instead of ConvertTo-CAInvUtcDate: a function call per row is the slowest part at this volume.
                $raw = $row.createdDateTime
                if ($raw -is [datetime]) { $when = if ($raw.Kind -eq [System.DateTimeKind]::Local) { $raw.ToUniversalTime() } else { $raw } }
                else {
                    $parsed = [datetimeoffset]::MinValue
                    if ([datetimeoffset]::TryParse([string]$raw, $invariant, $assumeUtc, [ref]$parsed)) { $when = $parsed.UtcDateTime }
                }
                if ($null -eq $when -or $when -lt $from) { continue }
                # A condensed row can cover days outside this window; only its times inside count.
                if ($null -ne $row.CAInvTimes) {
                    $weight = 0
                    foreach ($ticks in $row.CAInvTimes) { if ($ticks -ge $from.Ticks) { $weight++ } }
                }
                $interactiveCount += $weight
            }
            else { $nonInteractiveCount += $weight }
            # A condensed row keeps only applied entries; this keeps the "results withheld" check below honest.
            if ($row.CAInvHadPolicies) { $sawApplied = $true }
            $applied = $row.appliedConditionalAccessPolicies
            if ($null -eq $applied) { continue }
            foreach ($entry in $applied) {
                if ($null -eq $entry) { continue }
                $sawApplied = $true
                $result = [string]$entry.result
                if ($notApplied.Contains($result)) { continue }
                $bucket = $buckets[[string]$entry.id]
                if ($null -eq $bucket) { continue }
                # A result from the other state family was logged before the policy was switched (On to
                # Report-only or back). It describes the old state, so it is left out: the page measures the
                # policy as it is now, and StateSince shows from when that is.
                $reportOnlyResult = $result.StartsWith('reportOnly', [System.StringComparison]::Ordinal) -or $result.EndsWith('Reporting', [System.StringComparison]::Ordinal)
                if ($reportOnlyResult -ne $bucket.ReportOnly) { continue }
                # A sign-in interrupted for MFA or MFA registration is logged with 'failure' for other enforced
                # policies (terms of use, device) before the user completed the step; the completed sign-in is
                # logged again with the real results (Learn, concept-conditional-access-grant, multiple grant
                # controls). Those preliminary failures are not blocks.
                if ($result -eq 'failure' -and $interruptCodes.Contains([int]$row.status.errorCode)) { continue }
                $bucket.Evaluated += $weight
                if ($passed.Contains($result)) { continue }
                $kind = $kindOf[$result]
                # Token protection: the user can fix status 1004, and 1003 on Apple platforms, with a one-time
                # device registration upgrade at the next sign-in (Learn, deployment-guide-token-protection-apple
                # and -web-apps), so Microsoft calls them eligible for enforcement. Report-only only: an On policy
                # did block the sign-in.
                if ($result -eq 'reportOnlyFailure' -and $bucket.Feature.TokenOnly -and (Test-CAInvTokenProtectionSelfFix -Row $row)) { $kind = 'prompt' }
                if (-not $kind) { $kind = 'unknown'; $bucket.Unknown += $weight }
                elseif ($kind -eq 'block') { $bucket.BlockSignIns += $weight }

                $userId = [string]$row.userId
                $upn = [string]$row.userPrincipalName
                $userKey = if ($userId) { $userId } else { $upn.ToLowerInvariant() }
                $user = $bucket.Users[$userKey]
                if ($null -eq $user) {
                    $user = @{ UserId = $userId; Upn = $upn; Kinds = @{} }
                    $bucket.Users[$userKey] = $user
                }
                elseif (-not $user.Upn -and $upn) { $user.Upn = $upn }
                $state = $user.Kinds[$kind]
                if ($null -eq $state) {
                    $state = @{ Interactive = 0; NonInteractive = 0; Apps = @{}; Last = $null; Row = $null; Entry = $null; Result = $result }
                    $user.Kinds[$kind] = $state
                }
                if ($isInteractive) { $state.Interactive += $weight } else { $state.NonInteractive += $weight }
                $app = [string]$row.appDisplayName
                if (-not $app) { $app = [string]$row.resourceDisplayName }
                if ($app) { $state.Apps[$app] = $weight + [int]$state.Apps[$app] }
                if ($null -eq $when) { $when = ConvertTo-CAInvUtcDate $row.createdDateTime }
                if ($null -eq $state.Last -or ($null -ne $when -and $when -gt $state.Last)) {
                    $state.Last = $when; $state.Row = $row; $state.Entry = $entry; $state.Result = $result
                }
            }
        }
    }

    $rank = @{ block = 0; prompt = 1; unknown = 2 }
    $counts = @{ enabled = 0; enabledForReportingButNotEnforced = 0; disabled = 0 }
    $models = foreach ($policy in $policyList) {
        $id = [string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')
        $state = [string](Get-CAInvProperty -InputObject $policy -Path 'state' -Default '')
        if ($counts.ContainsKey($state)) { $counts[$state]++ }
        $bucket = if ($id) { $buckets[$id] } else { $null }
        $users = [System.Collections.Generic.List[object]]::new()
        $blocked = 0
        $prompted = 0
        # Report-only does not run 'Require app protection policy': Entra logs reportOnlyFailure even when the app
        # would satisfy it once the policy is On (Learn, policy-all-users-approved-app-or-app-protection). Those
        # failures say nothing about who would be blocked, so they are never counted as a block or a prompt.
        $appProtectionUntested = Test-CAInvPolicyAppProtectionReportOnly -Policy $policy
        if ($bucket -and $state -ne 'disabled') {
            foreach ($user in $bucket.Users.Values) {
                $worst = @($user.Kinds.Keys | Sort-Object { $rank[$_] })[0]
                $detail = $user.Kinds[$worst]
                if ($appProtectionUntested) {
                    $users.Add([pscustomobject]@{
                            UserPrincipalName = $user.Upn; UserId = $user.UserId; Result = 'unknown'
                            Interactive = $detail.Interactive; NonInteractive = $detail.NonInteractive
                            TopApp = @($detail.Apps.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key' } | Select-Object -First 1).Key
                            Client = (@([string]$detail.Row.deviceDetail.operatingSystem, [string]$detail.Row.clientAppUsed) | Where-Object { $_ }) -join ' · '
                            LastSeen = $(if ($detail.Last) { $detail.Last.ToString('o', $invariant) } else { $null })
                            Reason = "Entra logged '$($detail.Result)', but report-only does not run the app protection requirement, so whether this app would pass is not known."
                        })
                    continue
                }
                if ($worst -eq 'block') { $blocked++ } elseif ($worst -eq 'prompt') { $prompted++ }
                $topApp = @($detail.Apps.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key' } | Select-Object -First 1).Key
                $os = [string]$detail.Row.deviceDetail.operatingSystem
                $clientApp = [string]$detail.Row.clientAppUsed
                $users.Add([pscustomobject]@{
                        UserPrincipalName = $user.Upn
                        UserId            = $user.UserId
                        Result            = $worst
                        Interactive       = $detail.Interactive
                        NonInteractive    = $detail.NonInteractive
                        TopApp            = $topApp
                        Client            = (@($os, $clientApp) | Where-Object { $_ }) -join ' · '
                        LastSeen          = $(if ($detail.Last) { $detail.Last.ToString('o', $invariant) } else { $null })
                        Reason            = Get-CAInvImpactReason -Kind $worst -Result $detail.Result -Row $detail.Row -Entry $detail.Entry -Feature $bucket.Feature
                    })
            }
        }
        $evaluated = if ($bucket) { $bucket.Evaluated } else { 0 }
        $blockSignIns = if ($bucket) { $bucket.BlockSignIns } else { 0 }
        $unknown = if ($bucket) { $bucket.Unknown } else { 0 }

        # A state change updates modifiedDateTime, so the policy has been in its current state at least since
        # then. It is a lower bound: any other edit also moves it, so a policy can have been in this state longer.
        $since = ConvertTo-CAInvUtcDate (Get-CAInvProperty -InputObject $policy -Path 'modifiedDateTime')
        if ($null -eq $since) { $since = ConvertTo-CAInvUtcDate (Get-CAInvProperty -InputObject $policy -Path 'createdDateTime') }

        $userActions = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @() | Where-Object { $_ })
        $servicePrincipals = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.clientApplications.includeServicePrincipals' -Default @() | Where-Object { $_ })
        # Whole days in report-only, or $null when the start is unknown. Below the minimum, no impact seen does not
        # mean the policy is ready to switch on: too few sign-ins (monthly users, rare apps) were evaluated.
        $reportOnlyDays = if ($state -eq 'enabledForReportingButNotEnforced' -and $null -ne $since) { [int][math]::Floor(($Now - $since).TotalDays) } else { $null }
        $status = if ($state -eq 'disabled') { 'off' }
            # Microsoft does not evaluate user actions in report-only, so no data is no proof of no impact.
            elseif ($state -eq 'enabledForReportingButNotEnforced' -and $userActions.Count) { 'notest' }
            elseif ($appProtectionUntested) { 'appprotection' }
            # Workload identities sign in through their own log types, which this page does not read.
            elseif ($servicePrincipals.Count) { 'workload' }
            elseif ($blocked -gt 0) { 'block' }
            elseif ($prompted -gt 0) { 'prompt' }
            elseif ($unknown -gt 0) { 'unknown' }
            elseif ($state -eq 'enabledForReportingButNotEnforced' -and $null -eq $since) { 'reportonlynostart' }
            elseif ($null -ne $reportOnlyDays -and $reportOnlyDays -lt $ReportOnlyMinimumDays) { 'reportonlyshort' }
            elseif ($null -ne $since -and ($Now - $since).TotalDays -lt 7) { 'short' }
            else { 'none' }

        $warnings = [System.Collections.Generic.List[string]]::new()
        if (Test-CAInvPolicyCertificatePrompt -Policy $policy) { $warnings.Add('certificatePrompt') }
        if ($appProtectionUntested) { $warnings.Add('appProtectionReportOnly') }

        [pscustomobject]@{
            Id               = $id
            Name             = [string](Get-CAInvProperty -InputObject $policy -Path 'displayName' -Default '')
            State            = $state
            Targets          = Get-CAInvPolicyTargetText -Policy $policy
            Requires         = Get-CAInvPolicyRequiresText -Policy $policy
            StateSince       = $(if ($since) { $since.ToString('o', $invariant) } else { $null })
            ReportOnlyDays   = $reportOnlyDays
            Status           = $status
            Blocked          = $blocked
            Prompted         = $prompted
            SignInsEvaluated = $evaluated
            BlockRatePercent = $(if ($evaluated -gt 0 -and -not $appProtectionUntested) { [math]::Round(100.0 * $blockSignIns / $evaluated, 2) } else { $null })
            Warnings         = [string[]]$warnings.ToArray()
            Users            = @($users | Sort-Object @{ Expression = { $rank[$_.Result] } }, @{ Expression = { $_.Interactive + $_.NonInteractive }; Descending = $true }, UserPrincipalName)
        }
    }

    $errorText = $null
    # Graph returns appliedConditionalAccessPolicies empty when the connection lacks Policy.Read.All (or
    # Policy.Read.ConditionalAccess). Every sign-in lists every policy of the tenant, applied or not, so sign-ins
    # without a single entry while policies exist means the results were withheld, not that nothing applied.
    if (($interactiveCount + $nonInteractiveCount) -gt 0 -and -not $sawApplied -and $policyList.Count -gt 0) {
        $errorText = 'The sign-in log returned no Conditional Access results (appliedConditionalAccessPolicies is empty in every sign-in). Graph leaves it empty when the connection lacks Policy.Read.All, so impact cannot be measured.'
    }

    $configured = [bool]($TargetSet -and $TargetSet.Configured)
    [pscustomobject]@{
        Scope                 = @{
            Include       = $(if ($TargetSet) { [string[]]@($TargetSet.Include) } else { [string[]]@() })
            Exclude       = $(if ($TargetSet) { [string[]]@($TargetSet.Exclude) } else { [string[]]@() })
            Unmatched     = $(if ($TargetSet) { [string[]]@($TargetSet.Unmatched) } else { [string[]]@() })
            Total         = $policyList.Count
            Enabled       = $counts.enabled
            ReportOnly    = $counts.enabledForReportingButNotEnforced
            Disabled      = $counts.disabled
            ExcludedCount = $(if ($TargetSet) { @($TargetSet.Excluded).Count } else { 0 })
            Configured    = $configured
        }
        Window                = @{
            RequestedDays      = $WindowDays
            From               = $from.ToString('o', $invariant)
            To                 = $Now.ToString('o', $invariant)
            AvailableFrom      = $null
            InteractiveRows    = $interactiveCount
            NonInteractiveRows = $nonInteractiveCount
            ReadSeconds        = $null
            Source             = 'Graph'
        }
        BlockThresholdPercent = $BlockThresholdPercent
        ReportOnlyMinimumDays = $ReportOnlyMinimumDays
        Notes                 = [string[]]@()
        Error                 = $errorText
        Policies              = @($models)
    }
}

function Get-CAInvSignInStatValue {
    # Reads a value from the sign-in read stats under the first property name that exists.
    [CmdletBinding()]
    param([AllowNull()] [object] $Stats, [Parameter(Mandatory)] [string[]] $Name)
    foreach ($candidate in $Name) {
        $value = Get-CAInvProperty -InputObject $Stats -Path $candidate
        if ($null -ne $value) { return $value }
    }
    $null
}

function Get-CAInvPolicyImpactReport {
    <#
    .SYNOPSIS
    Reads what the Policy impact page needs and returns its model (Get-CAInvPolicyImpact), with Error set when
    the data could not be read. Never throws for a read failure, so the other report pages are not affected.
    .DESCRIPTION
    Reads the policies in their real state: MP.CA.Inv.Report-01 calls this after the policy view is turned off.
    Interactive sign-ins come from the run's cache (Read-CAInvSignIn), non-interactive sign-ins are read for the
    impact window only (Read-CAInvImpactNonInteractiveSignIn: Log Analytics as the base, with the periods it misses
    and the last two hours from Graph; Graph for the whole window when Log Analytics cannot be used). A failure of
    either read sets Error and drops both, so the page never shows a partial count as if it were measured. Window
    gets the source per kind and, for Log Analytics, the workspace, the grouped rows, the newest record (the real end
    of the window), the periods read from Graph (NonInteractiveGraphGaps), the start of the Graph tail and the daily
    cap times; for Graph, why Log Analytics was not used.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [object] $Setting)
    Write-CAInvTrace 'helper Get-CAInvPolicyImpactReport'
    $days = $Setting.Days
    $now = [datetime]::UtcNow
    $readError = $null
    $targetSet = $null
    $policies = @()
    try {
        $all = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $targetSet = Resolve-CAInvTargetPolicySet -Policies $all
        $policies = @($targetSet.Policies)
    }
    catch { $readError = "The Conditional Access policies could not be read: $($_.Exception.Message)" }

    $interactive = @()
    $nonInteractive = @()
    if (-not $readError) {
        try { $interactive = @(Read-CAInvSignIn) }
        catch { $readError = "The interactive sign-ins could not be read$(Get-CAInvImpactReadHint $_.Exception.Message): $($_.Exception.Message)" }
    }
    $nonAttempted = $false
    if (-not $readError) {
        $nonAttempted = $true
        $graphOnly = [bool](Get-CAInvProperty -InputObject $Setting -Path 'GraphOnly' -Default $false)
        try { $nonInteractive = @(Read-CAInvImpactNonInteractiveSignIn -Days $days -GraphOnly:$graphOnly) }
        catch {
            $interactive = @()
            $readError = "The non-interactive sign-ins could not be read$(Get-CAInvImpactReadHint $_.Exception.Message): $($_.Exception.Message)"
        }
    }

    $minimumDays = [int](Get-CAInvProperty -InputObject $Setting -Path 'ReportOnlyMinimumDays' -Default 14)
    $model = Get-CAInvPolicyImpact -Policies $policies -InteractiveRows $interactive -NonInteractiveRows $nonInteractive `
        -WindowDays $days -BlockThresholdPercent $Setting.ThresholdPercent -ReportOnlyMinimumDays $minimumDays -TargetSet $targetSet -Now $now
    $model.Notes = [string[]]@(Get-CAInvProperty -InputObject $Setting -Path 'Notes' -Default @() | Where-Object { $_ })
    # Which source served the non-interactive rows, also on a failed read, so the page can say what was tried.
    $nonStats = if ($nonAttempted) { try { Get-CAInvSignInReadStats -Kind NonInteractive } catch { $null } } else { $null }
    $nonSource = [string](Get-CAInvProperty -InputObject $nonStats -Path 'Source' -Default 'Graph')
    $model.Window.InteractiveSource = 'Graph'
    $model.Window.NonInteractiveSource = $nonSource
    $model.Window.Source = if ($nonSource -eq 'Log Analytics') { 'Graph and Log Analytics' } else { 'Graph' }
    $model.Window.NonInteractiveWorkspace = Get-CAInvProperty -InputObject $nonStats -Path 'Workspace'
    $model.Window.NonInteractiveFallbackKind = Get-CAInvProperty -InputObject $nonStats -Path 'FallbackKind'
    $model.Window.NonInteractiveFallbackReason = Get-CAInvProperty -InputObject $nonStats -Path 'FallbackReason'
    if ($nonSource -eq 'Log Analytics') {
        $model.Window.NonInteractiveGroupedRows = Get-CAInvProperty -InputObject $nonStats -Path 'GroupedRows'
        $latest = ConvertTo-CAInvUtcDate (Get-CAInvProperty -InputObject $nonStats -Path 'Latest')
        if ($latest) { $model.Window.NonInteractiveLatest = $latest.ToString('o', [cultureinfo]::InvariantCulture) }
    }
    # The periods the workspace missed (read from Graph instead), the start of the last two hours (always Graph) and
    # the daily cap times the workspace reported. Only for a read that succeeded.
    if ($nonSource -eq 'Log Analytics' -and $nonStats.Succeeded -eq $true) {
        $invariant = [cultureinfo]::InvariantCulture
        $model.Window.NonInteractiveGraphGaps = [object[]]@(foreach ($gap in @(Get-CAInvProperty -InputObject $nonStats -Path 'GraphGaps' -Default @())) {
                [pscustomobject]@{
                    From    = (ConvertTo-CAInvUtcDate $gap.From).ToString('o', $invariant)
                    To      = (ConvertTo-CAInvUtcDate $gap.To).ToString('o', $invariant)
                    SignIns = $gap.SignIns
                    Source  = [string](Get-CAInvProperty -InputObject $gap -Path 'Source' -Default 'Graph')
                }
            })
        $model.Window.NonInteractiveDefenderReason = Get-CAInvProperty -InputObject $nonStats -Path 'DefenderReason'
        $tailFrom = ConvertTo-CAInvUtcDate (Get-CAInvProperty -InputObject $nonStats -Path 'GraphTailFrom')
        if ($tailFrom) { $model.Window.NonInteractiveGraphTailFrom = $tailFrom.ToString('o', $invariant) }
        $model.Window.NonInteractiveDailyCap = [object[]]@(foreach ($value in @(Get-CAInvProperty -InputObject $nonStats -Path 'DailyCapReached' -Default @())) {
                $capped = ConvertTo-CAInvUtcDate $value
                if ($capped) { $capped.ToString('o', $invariant) }
            })
    }
    if ($readError) {
        $model.Error = $readError
        return $model
    }

    # Read time and how far back the log really reached (Entra keeps sign-ins for a limited time; see LogWindow.ps1).
    $seconds = 0.0
    $haveSeconds = $false
    $from = $now.AddDays(-$days)
    $earliest = [System.Collections.Generic.List[datetime]]::new()
    foreach ($kind in 'Interactive', 'NonInteractive') {
        $stats = try { Get-CAInvSignInReadStats -Kind $kind } catch { $null }
        $value = Get-CAInvSignInStatValue -Stats $stats -Name 'Seconds', 'ReadSeconds', 'DurationSeconds'
        if ($null -ne $value) { $seconds += [double]$value; $haveSeconds = $true }
        # Time spent checking Log Analytics before Graph was used is part of the read time too.
        $extra = Get-CAInvSignInStatValue -Stats $stats -Name 'LogAnalyticsSeconds'
        if ($null -ne $extra) { $seconds += [double]$extra }
        $first = ConvertTo-CAInvUtcDate (Get-CAInvSignInStatValue -Stats $stats -Name 'EarliestCreatedDateTime', 'Earliest', 'EarliestCreated')
        if ($null -ne $first) { $earliest.Add($first) }
    }
    if ($haveSeconds) { $model.Window.ReadSeconds = [math]::Round($seconds, 1) }
    # The interactive cache covers CAInventory.LookbackDays; a shorter lookback than the impact window cuts it off.
    $lookback = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
    if ($lookback -lt $days) { $earliest.Add($now.AddDays(-$lookback)) }
    if ($earliest.Count) {
        $available = ($earliest | Sort-Object -Descending | Select-Object -First 1)
        # A quiet first hour is not missing retention: only report a start that is more than a day late.
        if (($available - $from).TotalDays -gt 1) { $model.Window.AvailableFrom = $available.ToString('o', [cultureinfo]::InvariantCulture) }
    }
    $model
}
