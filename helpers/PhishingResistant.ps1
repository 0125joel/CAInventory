function Read-CAInvPhishingResistantRule {
    <#
    .SYNOPSIS
    Reads once what counts as phishing-resistant in this tenant: the built-in Phishing-resistant MFA strength, the method map and the Authentication methods policy.
    .DESCRIPTION
    A read error of the strength propagates. A read error of the methods policy is kept (PolicyError), because it matters only for a user who depends on it.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvPhishingResistantRule'
    $map = Read-CAInvConfig -Name 'method-strength-map'
    $methods = Get-CAInvProperty -InputObject $map -Path 'methods' -Default $null
    if (-not $methods) { throw 'Method-strength map unavailable.' }
    $names = @(if ($methods -is [System.Collections.IDictionary]) { @($methods.Keys) } else { @($methods.PSObject.Properties.Name) })

    $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0)
    $builtIn = @($strengths | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -eq '00000000-0000-0000-0000-000000000004' })
    $combinations = @()
    if ($builtIn.Count -eq 1) {
        $combinations = @(@(Get-CAInvProperty $builtIn[0] 'allowedCombinations' @()) | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -notmatch ',' })
    }
    if ($combinations.Count -eq 0) { throw 'Graph did not return the built-in Phishing-resistant MFA strength.' }

    $policyError = $null
    $configs = @()
    $migration = ''
    try {
        $policy = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
        if ($policy.Count -eq 1) { $configs = @(Get-CAInvProperty $policy[0] 'authenticationMethodConfigurations' @()); $migration = [string](Get-CAInvProperty $policy[0] 'policyMigrationState' '') }
    }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        $policyError = [string]$_.Exception.Message
    }
    $fido2 = @($configs | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -eq 'Fido2' })
    $x509 = @($configs | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -eq 'X509Certificate' })
    $fido2Config = if ($fido2.Count -eq 1) { $fido2[0] } else { $null }
    $x509Config = if ($x509.Count -eq 1) { $x509[0] } else { $null }

    $labels = @{}
    $onList = @{}
    $governs = @{}
    $certificateNames = @('x509CertificateMultiFactor', 'certificateBasedAuthentication')
    foreach ($name in $names) {
        $name = [string]$name
        $entry = Get-CAInvProperty -InputObject $methods -Path $name -Default $null
        $modes = @(@(Get-CAInvProperty -InputObject $entry -Path 'modes' -Default @()) | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $labels[$name] = [string](Get-CAInvProperty -InputObject $entry -Path 'label' -Default $name)
        # certificateBasedAuthentication has no modes in the map; it is on the list when the multifactor certificate is.
        $listModes = if ($name -eq 'certificateBasedAuthentication') { @('x509CertificateMultiFactor') } else { $modes }
        $onList[$name] = @($listModes | Where-Object { $_ -in $combinations }).Count -gt 0
        $governs[$name] = if ($name -in $certificateNames) { 'X509Certificate' } elseif ('fido2' -in $modes) { 'Fido2' } else { '' }
    }

    [pscustomobject]@{
        Labels          = $labels
        OnList          = $onList
        Governs         = $governs
        Fido2           = $fido2Config
        X509            = $x509Config
        PolicyError     = $policyError
        MigrationState  = $migration
        UserIndependent = @{
            Fido2          = Test-CAInvMethodTargetsShared -Config $fido2Config
            X509Certificate = Test-CAInvMethodTargetsShared -Config $x509Config
        }
        Cache           = @{}
    }
}

function Test-CAInvMethodTargetsShared {
    <#
    .SYNOPSIS
    True when the targets of a method give the same answer for every user: no exclusion and all users included. With passkey profiles any other include target can add or leave open a profile, so then all users must be the only one.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Config)
    if ($null -eq $Config) { return $true }
    if (@(Get-CAInvProperty -InputObject $Config -Path 'excludeTargets' -Default @()).Count -gt 0) { return $false }
    $includes = @(Get-CAInvProperty -InputObject $Config -Path 'includeTargets' -Default @())
    $others = @($includes | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -ne 'all_users' })
    if ($others.Count -eq $includes.Count) { return $false }
    $others.Count -eq 0 -or @(Get-CAInvProperty -InputObject $Config -Path 'passkeyProfiles' -Default @()).Count -eq 0
}

function Get-CAInvMethodTargetDecision {
    <#
    .SYNOPSIS
    Decides whether a user is covered by the include targets of a method and not excluded. Returns Verdict Covered, Off or NotRead, the covering targets, and Partial: the error of an include group whose profiles are therefore unknown.
    .DESCRIPTION
    Excluded wins. Group members come from Get-CAInvGroupMemberSet (transitive, once per run). Include groups are not read when all users is included, unless profiles must be read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string] $UserId,
        [switch] $NeedsProfiles
    )
    $includes = @(Get-CAInvProperty -InputObject $Config -Path 'includeTargets' -Default @())
    $excludes = @(Get-CAInvProperty -InputObject $Config -Path 'excludeTargets' -Default @())
    if ($includes.Count -eq 0) {
        return [pscustomobject]@{ Verdict = 'NotRead'; Reason = 'the method has no include targets in the Authentication methods policy'; Covering = @() }
    }
    $hasAllUsers = @($includes | Where-Object { [string](Get-CAInvProperty $_ 'id' '') -eq 'all_users' }).Count -gt 0
    $covering = [System.Collections.Generic.List[object]]::new()
    $includeError = $null
    foreach ($target in $includes) {
        $id = [string](Get-CAInvProperty $target 'id' '')
        if (-not $id) { continue }
        if ($id -eq 'all_users' -or $id -eq $UserId) { $covering.Add($target); continue }
        if ([string](Get-CAInvProperty $target 'targetType' 'group') -eq 'user') { continue }
        if ($hasAllUsers -and -not $NeedsProfiles) { continue }
        try {
            $set = Get-CAInvGroupMemberSet -GroupId $id
            if (-not $set.Gone -and $set.Ids.Contains($UserId)) { $covering.Add($target) }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if ($null -eq $includeError) { $includeError = [string]$_.Exception.Message }
        }
    }
    $isCovered = $covering.Count -gt 0
    if (-not $isCovered -and -not $includeError) {
        return [pscustomobject]@{ Verdict = 'Off'; Reason = 'the account is not in the target groups of the method'; Covering = @() }
    }
    $excludeError = $null
    foreach ($target in $excludes) {
        $id = [string](Get-CAInvProperty $target 'id' '')
        if (-not $id) { continue }
        if ($id -eq 'all_users' -or $id -eq $UserId) {
            return [pscustomobject]@{ Verdict = 'Off'; Reason = 'the account is excluded from the method'; Covering = @() }
        }
        if ([string](Get-CAInvProperty $target 'targetType' 'group') -eq 'user') { continue }
        try {
            $set = Get-CAInvGroupMemberSet -GroupId $id
            if (-not $set.Gone -and $set.Ids.Contains($UserId)) {
                return [pscustomobject]@{ Verdict = 'Off'; Reason = 'the account is excluded from the method'; Covering = @() }
            }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if ($null -eq $excludeError) { $excludeError = [string]$_.Exception.Message }
        }
    }
    if ($excludeError) { return [pscustomobject]@{ Verdict = 'NotRead'; Reason = $excludeError; Covering = @() } }
    if (-not $isCovered) { return [pscustomobject]@{ Verdict = 'NotRead'; Reason = $includeError; Covering = @() } }
    [pscustomobject]@{ Verdict = 'Covered'; Reason = ''; Covering = $covering.ToArray(); Partial = [string]$includeError }
}

function New-CAInvMethodOutcome {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [string] $Method,
        [string] $Label = '',
        [string] $Reason = '',
        [string] $Type = '',
        [object[]] $Profiles = @(),
        # Keys only: why a profile of the account is unknown. A blocked key is then not proven to be blocked.
        [string] $Open = ''
    )
    [pscustomobject]@{ Kind = $Kind; Method = $Method; Label = $Label; Reason = $Reason; Type = $Type; Profiles = @($Profiles); Open = $Open }
}

function Get-CAInvMethodOutcome {
    <#
    .SYNOPSIS
    The outcome for one registered method that is on the list: Strong, Off, Gap, Rules, NotRead, or Keys (a passkey that needs its key restrictions judged).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $UserId,
        [Parameter(Mandatory)] $Rule
    )
    $label = [string]$Rule.Labels[$Name]
    $isCertificate = [string]$Rule.Governs[$Name] -eq 'X509Certificate'
    $config = if ($isCertificate) { $Rule.X509 } else { $Rule.Fido2 }
    $setting = if ($isCertificate) { 'Certificate-based authentication' } else { 'Passkey (FIDO2)' }
    if ($Rule.PolicyError) {
        return New-CAInvMethodOutcome -Kind NotRead -Method $Name -Label $label -Reason "The Authentication methods policy could not be read: $($Rule.PolicyError)"
    }
    if ($null -eq $config) {
        return New-CAInvMethodOutcome -Kind NotRead -Method $Name -Label $label -Reason "The $setting setting is not returned by the Authentication methods policy."
    }
    $state = [string](Get-CAInvProperty $config 'state' '')
    if (-not $state) {
        return New-CAInvMethodOutcome -Kind NotRead -Method $Name -Label $label -Reason "The $setting setting has no state."
    }
    if ($state -notin @('enabled', 'disabled')) {
        return New-CAInvMethodOutcome -Kind NotRead -Method $Name -Label $label -Reason "The $setting setting has the unknown state '$state'."
    }
    if ($state -ne 'enabled') {
        return New-CAInvMethodOutcome -Kind Off -Method $Name -Label $label -Reason 'the method is turned off in the Authentication methods policy'
    }

    $profiles = @(Get-CAInvProperty $config 'passkeyProfiles' @())
    $needsProfiles = (-not $isCertificate) -and $profiles.Count -gt 0
    $decision = Get-CAInvMethodTargetDecision -Config $config -UserId $UserId -NeedsProfiles:$needsProfiles
    if ($decision.Verdict -eq 'Off') { return New-CAInvMethodOutcome -Kind Off -Method $Name -Label $label -Reason $decision.Reason }
    if ($decision.Verdict -eq 'NotRead') { return New-CAInvMethodOutcome -Kind NotRead -Method $Name -Label $label -Reason $decision.Reason }

    # The rest depends only on the targets that cover the user, so users with the same targets share the outcome.
    $cacheKey = "$Name|$(@($decision.Covering | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') } | Sort-Object) -join ',')|$($decision.Partial)"
    if (-not $Rule.Cache.ContainsKey($cacheKey)) {
        $Rule.Cache[$cacheKey] = Get-CAInvCoveredMethodOutcome -Name $Name -Label $label -Config $config -Decision $decision -Certificate:$isCertificate
    }
    $Rule.Cache[$cacheKey]
}

function Get-CAInvCoveredMethodOutcome {
    <#
    .SYNOPSIS
    The outcome of a method that is on and covers the user: the certificate mode, or the passkey profiles and their key restrictions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Name,
        [string] $Label,
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] $Decision,
        [switch] $Certificate
    )
    if ($Certificate) {
        if ($Name -ne 'certificateBasedAuthentication') { return New-CAInvMethodOutcome -Kind Strong -Method $Name -Label $label }
        $rules = @(Get-CAInvProperty $config 'authenticationModeConfiguration.rules' @() | Where-Object { $_ })
        if ($rules.Count -gt 0) { return New-CAInvMethodOutcome -Kind Rules -Method $Name -Label $label }
        $mode = [string](Get-CAInvProperty $config 'authenticationModeConfiguration.x509CertificateAuthenticationDefaultMode' '')
        if ($mode -eq 'x509CertificateMultiFactor') { return New-CAInvMethodOutcome -Kind Strong -Method $Name -Label $label }
        if ($mode -eq 'x509CertificateSingleFactor') {
            return New-CAInvMethodOutcome -Kind Gap -Method $Name -Label 'Certificate' -Reason 'the tenant treats certificates as single-factor'
        }
        return New-CAInvMethodOutcome -Kind Rules -Method $Name -Label $label
    }

    # Passkeys: the profiles that allow this passkey type decide. Without profiles the configuration itself is the profile.
    $type = if ($Name -eq 'passKeySynced') { 'synced' } else { 'deviceBound' }
    $candidates = @()
    # Why a profile of the account is unknown. It never hides a passkey that another profile allows, and never proves a gap.
    $open = ''
    $profiles = @(Get-CAInvProperty $Config 'passkeyProfiles' @())
    if ($profiles.Count -eq 0) {
        # Microsoft retires this property in favour of the profiles, so a missing one means no restriction here.
        $restriction = Get-CAInvProperty $Config 'keyRestrictions' $null
        $candidates = @([pscustomobject]@{ Restriction = $restriction; Enforced = $(if ($null -eq $restriction) { $false } else { Test-CAInvKeyRestrictionEnforced $restriction }) })
    }
    else {
        if ($decision.Partial) { $open = $decision.Partial }
        $named = @($decision.Covering | ForEach-Object { @(Get-CAInvProperty $_ 'allowedPasskeyProfiles' @()) } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        $unnamed = @($decision.Covering | Where-Object { @(Get-CAInvProperty $_ 'allowedPasskeyProfiles' @()).Count -eq 0 }).Count -gt 0
        $knownIds = @($profiles | ForEach-Object { [string](Get-CAInvProperty $_ 'id' '') })
        if (@($named | Where-Object { $_ -notin $knownIds }).Count -gt 0) { $open = 'a passkey profile of the account was not returned by the Authentication methods policy' }
        $judged = @(foreach ($passkeyProfile in $profiles) {
            $types = @(([string](Get-CAInvProperty $passkeyProfile 'passkeyTypes' '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $restriction = Get-CAInvProperty $passkeyProfile 'keyRestrictions' $null
            [pscustomobject]@{
                Named = [string](Get-CAInvProperty $passkeyProfile 'id' '') -in $named
                Allows = $type -in $types
                Known = $types.Count -gt 0 -and @($types | Where-Object { $_ -notin @('deviceBound', 'synced') }).Count -eq 0
                Enforced = Test-CAInvKeyRestrictionEnforced $restriction
                Restriction = $restriction
            }
        })
        $own = @($judged | Where-Object { $_.Named })
        if ($unnamed) {
            # The target does not say which profile applies. That is no problem while every profile gives the same answer.
            if ($judged.Count -eq 1 -or @($judged | Where-Object { -not ($_.Allows -and $false -eq $_.Enforced) }).Count -eq 0) { $own = $judged }
            elseif (@($judged | Where-Object { $_.Allows -or -not $_.Known }).Count -gt 0) { $open = 'a target of the method does not name the passkey profile that applies to the account' }
        }
        if (@($own | Where-Object { -not $_.Allows -and -not $_.Known }).Count -gt 0) { $open = 'a passkey profile of the account has a passkey type this pack does not know' }
        $candidates = @($own | Where-Object { $_.Allows })
    }
    # A profile that enforces no key restriction lets every passkey of this type count, without a read.
    if (@($candidates | Where-Object { $false -eq $_.Enforced }).Count -gt 0) {
        return New-CAInvMethodOutcome -Kind Strong -Method $Name -Label $label
    }
    if (@($candidates | Where-Object { $null -eq $_.Enforced }).Count -gt 0) {
        $open = 'the Authentication methods policy did not return whether the key restrictions of the passkeys are enforced'
        $candidates = @($candidates | Where-Object { $_.Enforced })
    }
    if ($candidates.Count -gt 0) { return New-CAInvMethodOutcome -Kind Keys -Method $Name -Label $label -Type $type -Profiles $candidates -Open $open }
    if ($open) { return New-CAInvMethodOutcome -Kind NotRead -Method $Name -Label $label -Reason $open }
    $what = if ($type -eq 'synced') { 'synced' } else { 'device-bound' }
    New-CAInvMethodOutcome -Kind Off -Method $Name -Label $label -Reason "the passkey profiles of the account do not allow $what passkeys"
}

function Test-CAInvKeyRestrictionEnforced {
    <#
    .SYNOPSIS
    True or false as Graph returns it, or $null when it is not returned.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Restriction)
    if ($null -eq $Restriction) { return $null }
    $enforced = Get-CAInvProperty -InputObject $Restriction -Path 'isEnforced' -Default $null
    if ($enforced -is [bool]) { $enforced } else { $null }
}

function Get-CAInvUserFido2Key {
    <#
    .SYNOPSIS
    The FIDO2 keys of a user, read once per run (run store Directory). A failed read is kept for the run too.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $UserId)
    $store = Get-CAInvRunStore -Name Directory
    $key = "fido2|$UserId"
    if (-not $store.ContainsKey($key)) {
        try {
            $keys = @(Read-CAInvGraph -Uri "users/$UserId/authentication/fido2Methods" -ApiVersion v1.0)
            $store[$key] = @{ Keys = $keys; Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store[$key] = @{ Keys = @(); Error = [string]$_.Exception.Message }
        }
    }
    $entry = $store[$key]
    [pscustomobject]@{ Keys = @($entry.Keys); Error = [string]$entry.Error }
}

function Get-CAInvKeyVerdict {
    <#
    .SYNOPSIS
    Judges the keys of one passkey method: Yes (a usable key), Off (every key is blocked) or NotRead (with the reason).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Outcome, [Parameter(Mandatory)] [string] $UserId)
    $fetched = Get-CAInvUserFido2Key -UserId $UserId
    if ($fetched.Error) { return [pscustomobject]@{ Verdict = 'NotRead'; Reason = $fetched.Error; Model = '' } }
    $keys = @($fetched.Keys | Where-Object { [string](Get-CAInvProperty $_ 'passkeyType' '') -eq $Outcome.Type })
    if ($keys.Count -eq 0) {
        return [pscustomobject]@{ Verdict = 'NotRead'; Reason = "no $($Outcome.Type) FIDO2 key was returned for the account, so the key restrictions are not established"; Model = '' }
    }
    $blockedBy = $null
    # A key of a type Graph does not name may be a usable one, so the others do not prove a gap.
    $untyped = @($fetched.Keys | Where-Object { [string](Get-CAInvProperty $_ 'passkeyType' '') -notin @('deviceBound', 'synced') })
    $unread = if ($Outcome.Open) { $Outcome.Open } elseif ($untyped.Count -gt 0) { 'a FIDO2 key has no known passkey type, so its key restrictions are not established' } else { $null }
    foreach ($key in $keys) {
        $aaGuid = ([string](Get-CAInvProperty $key 'aaGuid' '')).Trim().ToLowerInvariant()
        if (-not $aaGuid) { if ($null -eq $unread) { $unread = 'a FIDO2 key has no AAGUID, so its key restrictions are not established' }; continue }
        $usable = $false
        $unjudged = $null
        foreach ($passkeyProfile in $Outcome.Profiles) {
            $restriction = $passkeyProfile.Restriction
            $mode = [string](Get-CAInvProperty $restriction 'enforcementType' '')
            if ($mode -notin @('allow', 'block')) { $unjudged = "the key restriction has the enforcement type '$mode'"; continue }
            $listed = @(Get-CAInvProperty $restriction 'aaGuids' @() | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() }) -contains $aaGuid
            if (($mode -eq 'allow' -and $listed) -or ($mode -eq 'block' -and -not $listed)) { $usable = $true; break }
        }
        if ($usable) { return [pscustomobject]@{ Verdict = 'Yes'; Reason = ''; Model = '' } }
        if ($unjudged) { if ($null -eq $unread) { $unread = $unjudged }; continue }
        if ($null -eq $blockedBy) { $blockedBy = $key }
    }
    if ($null -ne $unread) { return [pscustomobject]@{ Verdict = 'NotRead'; Reason = $unread; Model = '' } }
    $model = [string](Get-CAInvProperty $blockedBy 'model' '')
    $shown = if ($model) { $model } else { [string](Get-CAInvProperty $blockedBy 'aaGuid' '') }
    [pscustomobject]@{ Verdict = 'Off'; Reason = "the key restrictions do not allow this passkey: $shown"; Model = $model }
}

function Get-CAInvPhishingResistance {
    <#
    .SYNOPSIS
    Decides for one user whether a phishing-resistant method counts. Returns State (Yes, No, NotRead, Investigate) and the lists that explain it.
    .DESCRIPTION
    Key restrictions of passkeys are judged per key. The FIDO2 keys are read only with -ReadKeys, once per user and only when no other method already counts. Without -ReadKeys such a passkey counts and KeyRestrictionsNotChecked is set.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $UserId,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Methods,
        [Parameter(Mandatory)] $Rule,
        [switch] $ReadKeys
    )
    $names = @(@($Methods) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $strong = [System.Collections.Generic.List[string]]::new()
    $turnedOff = [System.Collections.Generic.List[object]]::new()
    $gaps = [System.Collections.Generic.List[object]]::new()
    $rules = [System.Collections.Generic.List[string]]::new()
    $unknown = [System.Collections.Generic.List[string]]::new()
    $notRead = [System.Collections.Generic.List[string]]::new()
    $keyChecks = [System.Collections.Generic.List[object]]::new()
    # Without -ReadKeys only the state matters (every user of the tenant), so one method that always counts ends the work.
    if (-not $ReadKeys) {
        $always = @($names | Where-Object { $Rule.Labels.ContainsKey($_) -and $Rule.OnList[$_] -and -not $Rule.Governs[$_] })
        if ($always.Count -gt 0) { $names = $always }
    }
    foreach ($name in $names) {
        if (-not $Rule.Labels.ContainsKey($name)) { $unknown.Add($name); continue }
        if (-not $Rule.OnList[$name]) { continue }
        $governs = [string]$Rule.Governs[$name]
        if (-not $governs) { $strong.Add($name); continue }
        $shared = [bool]$Rule.UserIndependent[$governs]
        if ($shared -and $Rule.Cache.ContainsKey($name)) { $outcome = $Rule.Cache[$name] }
        else {
            $outcome = Get-CAInvMethodOutcome -Name $name -UserId $UserId -Rule $Rule
            if ($shared) { $Rule.Cache[$name] = $outcome }
        }
        switch ($outcome.Kind) {
            'Strong' { $strong.Add($name) }
            'Off' { $turnedOff.Add($outcome) }
            'Gap' { $gaps.Add($outcome) }
            'Rules' { $rules.Add($name) }
            'NotRead' { $notRead.Add($outcome.Reason) }
            'Keys' { $keyChecks.Add($outcome) }
        }
    }
    $notChecked = $false
    if ($keyChecks.Count -gt 0) {
        if (-not $ReadKeys) {
            foreach ($check in $keyChecks) { $strong.Add($check.Method) }
            $notChecked = $true
        }
        elseif ($strong.Count -eq 0) {
            foreach ($check in $keyChecks) {
                $verdict = Get-CAInvKeyVerdict -Outcome $check -UserId $UserId
                if ($verdict.Verdict -eq 'Yes') { $strong.Add($check.Method) }
                elseif ($verdict.Verdict -eq 'Off') { $turnedOff.Add((New-CAInvMethodOutcome -Kind Off -Method $check.Method -Label $check.Label -Reason $verdict.Reason)) }
                else { $notRead.Add($verdict.Reason) }
            }
        }
    }
    $strongNames = @($strong | Sort-Object -Unique)
    if ($strongNames.Count -gt 0) {
        return [pscustomobject]@{
            State = 'Yes'; Strong = $strongNames; TurnedOff = @($turnedOff); Rules = @(); UnknownValues = @(); Gaps = @()
            Reason = ''; KeyRestrictionsNotChecked = $notChecked
        }
    }
    $state = if ($notRead.Count -gt 0) { 'NotRead' } elseif ($unknown.Count -gt 0 -or $rules.Count -gt 0) { 'Investigate' } else { 'No' }
    [pscustomobject]@{
        State = $state; Strong = @(); TurnedOff = @($turnedOff); Rules = @($rules | Sort-Object -Unique)
        UnknownValues = @($unknown | Sort-Object -Unique); Gaps = @($gaps)
        Reason = $(if ($notRead.Count -gt 0) { [string]$notRead[0] } else { '' }); KeyRestrictionsNotChecked = $notChecked
    }
}
