function Get-CAInvWhatIfAnswer {
    <#
    .SYNOPSIS
    Per policy whether an app is in it, as What If of Conditional Access says: policy id -> 'In' or 'Out'. Empty without an answer.
    .DESCRIPTION
    Two things decide whether a policy is for an app without the policy showing it: which apps are part of a group such as
    Office 365, and which apps an application filter matches. What If (Graph: conditionalAccess/evaluate) knows both. It simulates
    a sign-in and changes nothing; Policy.Read.All is enough. Maester sends the question (Test-MtConditionalAccessWhatIf).
    A policy that does not apply comes with a reason. The reason 'application' means that the app is not in the policy. The app
    is looked at before the user, so any enabled user will do. Only reasons that were measured to come after the app prove that
    it is in: the reason 'clientApps' can hide that the app is not in the policy, so that reason proves nothing, and the question
    is about a client that the policy is for: a browser, or a mobile or desktop app. For an older client there is no answer.
    Each answer is held against the policies that name their apps one by one. When one of them does not agree, What If works in
    another way than this function expects: from then on no answer is used in this run, and a check that already used one stops
    with an error. A question takes about a second. It is asked once per app and client in a run, and a run asks 100 of them at
    most. After any other failure the answers that were given stay in use, and nothing more is asked.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Application,
        [ValidateSet('browser', 'mobileAppsAndDesktopClients')] [string] $Client = 'browser'
    )
    $guid = '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    if ($Application -notmatch $guid) { return @{} }
    $key = "$Application $Client"
    $store = Get-CAInvRunStore -Name WhatIf
    $check = Get-CAInvEvaluatedCheckId
    if ($store.ContainsKey($key)) { $store['used'] = $check; return $store[$key] }
    if ($store.ContainsKey('stopped')) { return @{} }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $wrong = $false
    try {
        if (-not $store.ContainsKey('user')) {
            $store['user'] = [string](@(Read-CAInvGraph -Uri 'users' -Filter 'accountEnabled eq true' -QueryParameters @{ '$select' = 'id'; '$top' = '1' } -FirstPage | Where-Object { $_ })[0]).id
        }
        if ($store['user'] -notmatch $guid) { throw 'no enabled user was found to ask about.' }
        if (@($store.Keys | Where-Object { $_ -like '* *' }).Count -ge 100) { throw 'the limit of 100 questions in one run was reached.' }
        $rows = @(Test-MtConditionalAccessWhatIf -UserId $store['user'] -IncludeApplications $Application -DevicePlatform windows -ClientAppType $Client -AllResults -ErrorAction Stop | Where-Object { $_ })
        if ($rows.Count -eq 0) { throw 'the answer held no policies.' }
        $answer = @{}
        $planRules = Get-CAInvRunStore -Name PlanRule
        foreach ($row in $rows) {
            $said = ConvertFrom-CAInvWhatIfReason -Row $row
            if (-not $said) { continue }
            # What If returns a rule of a plan under its id; what its plan says about apps is in the merged rule.
            $subject = if ($planRules.ContainsKey([string]$row.id)) { $planRules[[string]$row.id] } else { $row }
            $named = Test-CAInvPolicyNamesApplication -Policy $subject -Application $Application
            if ($null -ne $named -and $named -ne ($said -eq 'In')) {
                foreach ($old in @($store.Keys | Where-Object { $_ -like '* *' })) { $store.Remove($old) }
                $wrong = $true
                throw 'the answer does not agree with a policy that names its apps.'
            }
            $answer[[string]$row.id] = $said
        }
        $store[$key] = $answer
        $store['used'] = $check
        Write-CAInvTrace "whatif app=$Application client=$Client policies=$($rows.Count) known=$($answer.Count) seconds=$(Format-CAInvTraceSecond $watch)"
        $answer
    }
    catch {
        # One failure ends it for this run, so a missing permission is not met again for every app.
        $store['stopped'] = [string]$_.Exception.Message
        Write-CAInvTrace "whatif failed app=$Application seconds=$(Format-CAInvTraceSecond $watch) error=$($_.Exception.Message)"
        # What this check decided with an earlier answer can be wrong too.
        if ($wrong -and $check -and $store['used'] -eq $check) { throw "What If of Conditional Access cannot be relied on: $($_.Exception.Message)" }
        @{}
    }
}

function ConvertFrom-CAInvWhatIfReason {
    # What one policy in the answer of What If says about the app: 'In', 'Out', or '' when the reason does not tell.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Row)
    $reasons = @(@(Get-CAInvProperty -InputObject $Row -Path 'analysisReasons' -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
    if ((Get-CAInvProperty -InputObject $Row -Path 'policyApplies' -Default $false) -eq $true) { return 'In' }
    if ($reasons -contains 'application') { return 'Out' }
    $after = 'users', 'devicePlatform', 'devices', 'signInRisk', 'userRisk', 'authenticationFlow'
    if ($reasons.Count -gt 0 -and @($reasons | Where-Object { $_ -notin $after }).Count -eq 0) { return 'In' }
    ''
}

function Test-CAInvPolicyNamesApplication {
    <#
    .SYNOPSIS
    Whether a policy is for this app when the policy itself shows it: true or false. Nothing when a group of apps or a filter decides.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [string] $Application)
    $include = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.includeApplications' -Default @() | Where-Object { $_ })
    $exclude = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ })
    $filter = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '')
    # A user action or an authentication context is not about apps.
    if ($include.Count -eq 0 -and -not $filter) { return }
    if ($exclude -contains $Application) { return $false }
    $in = $include -contains 'All' -or $include -contains $Application
    # A filter only adds apps, only leaves apps out, or does something that this pack does not know.
    if ($filter -notin '', $(if ($in) { 'include' } else { 'exclude' })) { return }
    # A group, or any other word, stands for apps that the policy does not show. Only the list that can still change the answer matters.
    $groups = @(Get-CAInvApplicationGroupId | Where-Object { $_ -ne $Application })
    $rest = if ($in) { $exclude } else { $include }
    if (@($rest | Where-Object { $_ -notin 'All', 'None' -and ($_ -in $groups -or -not (Test-CAInvObjectId $_)) }).Count -gt 0) { return }
    $in
}

function Get-CAInvPolicyApplicationAnswer {
    <#
    .SYNOPSIS
    What If about one policy that is on and one app: 'In', 'Out', or '' when the policy shows it itself or there is no answer.
    .DESCRIPTION
    An application filter matches one app at a time. So the question is always about one app: the id of the Windows Azure Service
    Management API stands for Azure Resource Manager here, and about a word such as MicrosoftAdminPortals there is no answer. To
    know something about a group, ask about its apps (Get-CAInvApplicationPart).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [string] $Application)
    $id = [string](Get-CAInvProperty -InputObject $Policy -Path 'id' -Default '')
    if (-not $id -or -not (Test-CAInvObjectId $Application) -or -not (Test-CAInvPolicyEnabled -Policy $Policy)) { return '' }
    $filter = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '')
    if (-not $filter -and @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.includeApplications' -Default @()).Count -eq 0) { return '' }
    if ($null -ne (Test-CAInvPolicyNamesApplication -Policy $Policy -Application $Application)) { return '' }
    # Learn says which apps are in the other two groups, so without a filter only an app that is not in the list needs a question.
    $named = @('includeApplications', 'excludeApplications' | ForEach-Object { Get-CAInvProperty -InputObject $Policy -Path "conditions.applications.$_" -Default @() })
    $groups = @(Get-CAInvApplicationGroupId)
    $word = @($named | Where-Object { $_ -and $_ -notin 'All', 'None' -and $_ -notin $groups -and -not (Test-CAInvObjectId $_) }).Count -gt 0
    if (-not $filter -and -not $word -and @($groups | Where-Object { $_ -in $named -and ($_ -eq 'Office365' -or (Test-CAInvApplicationMayBePart -Application $Application -Group $_)) }).Count -eq 0) { return '' }
    $clients = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
    $client = if ($clients.Count -eq 0 -or $clients -contains 'all' -or $clients -contains 'browser') { 'browser' } elseif ($clients -contains 'mobileAppsAndDesktopClients') { 'mobileAppsAndDesktopClients' } else { return '' }
    [string](Get-CAInvWhatIfAnswer -Application $Application -Client $client)[$id]
}

function Get-CAInvWhatIfNote {
    # Why What If gave no answer in this run, as a sentence for a fact; '' when it did.
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $why = [string](Get-CAInvRunStore -Name WhatIf)['stopped']
    if ($why) { "What If of Conditional Access could not say which apps are in the policy: $why" } else { '' }
}
