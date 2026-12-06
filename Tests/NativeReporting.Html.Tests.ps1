BeforeAll {
    . (Join-Path $PSScriptRoot '../native/helpers/ReportBuilder.ps1')

    $script:Meta = @{ TenantId = '11111111-2222-3333-4444-555555555555'; GeneratedAt = '2026-12-06T12:41:00Z'; PackVersion = '0.1.0' }

    function New-FxUser {
        param([string] $Upn = 'a@contoso.com', [string] $Name = 'Anna', [bool] $Admin = $false, [bool] $Pr = $false,
            [bool] $Mfa = $true, $Meets = $true, [bool] $SignInKnown = $true, [string[]] $Methods = @('microsoftAuthenticatorPush'))
        [pscustomobject]@{
            Id = [guid]::NewGuid().ToString(); UserPrincipalName = $Upn; DisplayName = $Name; IsAdmin = $Admin
            MfaRegistered = $Mfa; PhishingResistant = $Pr; Methods = $Methods; DefaultMethod = 'microsoftAuthenticatorPush'
            DefaultMethodKnown = $true; StrongestMethod = 'microsoftAuthenticatorPush'; MeetsMinimum = $Meets
            LastSuccessfulSignIn = [datetime]'2026-12-05T08:28:00Z'; LastSuccessfulSignInKnown = $SignInKnown
        }
    }

    function New-FxReport {
        param([object[]] $Users = @((New-FxUser)), [string] $UsersError, [bool] $Measured = $true, [bool] $SignInRead = $true)
        [pscustomobject]@{
            Users = $Users; Readiness = $null; UsersError = $UsersError
            SignIn = @{ Read = $SignInRead; Reason = $(if ($SignInRead) { $null } else { 'Forbidden' }) }
            Matrix = [pscustomobject]@{
                Rows = @(
                    @{ Method = 'fido2'; State = 'enabled'; RegisteredUsers = 4; DefaultUsers = 0; StrengthEligible = $true; Observed = $(if ($Measured) { 12 } else { $null }) }
                    @{ Method = 'email'; State = 'enabled'; RegisteredUsers = 0; DefaultUsers = 0; StrengthEligible = $false; Observed = $(if ($Measured) { 0 } else { $null }) }
                    @{ Method = 'qrCodePin'; State = 'disabled'; RegisteredUsers = 0; DefaultUsers = 0; StrengthEligible = $null; Observed = $(if ($Measured) { 0 } else { $null }) }
                )
                Usage = @{ Measured = $Measured; Reason = $(if ($Measured) { '' } else { 'A selected diagnostic workspace is required.' }); WindowDays = 90 }
                UnknownMethods = @(); UnmatchedUsage = @(); UsersWithoutPreferredMethodField = 1; MigrationState = 'migrationComplete'; Error = $null
            }
        }
    }

    function New-FxCheck([string] $Id, [string] $Status, [string] $Summary = 'Summary') {
        @{ CheckId = $Id; TestId = "MP.CAI.$Id"; Status = $Status; Summary = $Summary }
    }

    function New-FxPlan {
        param([string[]] $DrillUsers = @('x@contoso.com'))
        $cond = @{
            Label = 'Two accounts'; Why = 'Because <b>why</b>'; Status = 'Ready'; Manual = $false; Detail = 'Fine'
            Checks = @((New-FxCheck 'Emergency-01' 'Ready' 'Fine')); RequiresSetting = $null; Drilldown = $null
        }
        $manual = @{
            Label = 'Alert fires'; Why = 'w'; Status = 'Not assessed'; Manual = $true; Detail = 'Manual evidence is required.'
            Checks = @((New-FxCheck 'Emergency-06' 'Review required' 'Manual evidence is required.')); RequiresSetting = $null; Drilldown = $null
        }
        $drill = @{
            Label = 'Every holder'; Why = 'w'; Status = 'Review required'; Manual = $false; Detail = "$($DrillUsers.Count) admins without a phishing-resistant method"
            Checks = @((New-FxCheck 'Auth-12' 'Review required' 'Review')); RequiresSetting = $null
            Drilldown = @{ Key = 'adminsWithoutPhishingResistant'; Users = [string[]]$DrillUsers; Error = $null }
        }
        [pscustomobject]@{
            Waves = @(
                [pscustomobject]@{ Id = 'emergency'; Order = 1; Name = 'Emergency accounts'; Intro = 'Intro 1'; Gate = 'OpenPendingManual'; OutOfOrder = $false; Conditions = @($cond, $manual) }
                [pscustomobject]@{ Id = 'admins'; Order = 2; Name = 'Admins'; Intro = 'Intro 2'; Gate = 'Closed'; OutOfOrder = $false; Conditions = @($drill) }
                [pscustomobject]@{ Id = 'users'; Order = 3; Name = 'End users'; Intro = 'Intro 3'; Gate = 'Open'; OutOfOrder = $true; Conditions = @($cond) }
            )
            NonSequential = [pscustomobject]@{ Name = 'Conditions per policy type'; Intro = 'Per type'; Conditions = @($cond) }
        }
    }

    function Get-FxData([string] $Html) {
        $m = [regex]::Match($Html, '(?s)<script type="application/json" id="cai-data">(.*?)</script>')
        $m.Groups[1].Value
    }
    function Get-FxScript([string] $Html) {
        [regex]::Match($Html, '(?s)</script>\s*<script>(.*?)</script>').Groups[1].Value
    }
}

Describe 'HTML builders' {
    It 'HB-1: escapes markup in static text and in the JSON data' {
        $evil = '<img src=x onerror=alert(1)>@x'
        $report = New-FxReport -Users @((New-FxUser -Upn $evil -Name '<b>x</b>'))
        $html = New-CaiRegistrationHtml -Report $report -Meta $script:Meta
        $html | Should -Not -Match '<img src=x'
        $html | Should -Not -Match '<b>x</b>'
        (Get-FxData $html) | Should -Match '\\u003cimg'

        $plan = New-FxPlan -DrillUsers @($evil)
        $rollout = New-CaiRolloutHtml -Plan $plan -Meta $script:Meta
        $rollout | Should -Not -Match '<img src=x'
        $rollout | Should -Not -Match '<b>why</b>'
        $rollout | Should -Match '&lt;b&gt;why&lt;/b&gt;'
        (Get-FxData $rollout) | Should -Match '\\u003cimg'
        ConvertTo-CaiHtmlText "<&>`"'" | Should -Be '&lt;&amp;&gt;&quot;&#39;'
        ConvertTo-CaiHtmlText $null | Should -Be ''
    }

    It 'HB-2: a closing script tag inside the data does not break out of the data element' {
        $evil = '</script><script>alert(1)</script>'
        $html = New-CaiRegistrationHtml -Report (New-FxReport -Users @((New-FxUser -Name $evil))) -Meta $script:Meta
        $html | Should -Not -Match '<script>alert'
        ([regex]::Matches($html, '</script>')).Count | Should -Be 2
        $data = Get-FxData $html
        $data | Should -Not -Match '[<>&]'
        (ConvertFrom-Json $data).users[0].name | Should -Be $evil
        (ConvertTo-CaiScriptJson ([string]::Concat('a', [char]0x2028, 'b'))) | Should -Match '\\u2028'
    }

    It 'HB-3: an empty user list shows 0 members; a read error shows the banner instead of 0' {
        $html = New-CaiRegistrationHtml -Report (New-FxReport -Users @()) -Meta $script:Meta
        $html | Should -Match '<div class="n">0</div><div class="l">members</div>'
        $err = New-CaiRegistrationHtml -Report (New-FxReport -Users @() -UsersError 'Forbidden <x>') -Meta $script:Meta
        $err | Should -Match 'User registration could not be read: Forbidden &lt;x&gt;'
        $err | Should -Not -Match '>members<'
        $err | Should -Match 'id="matrix"'
    }

    It 'HB-4: unmeasured usage shows the banner and never a 0 in the observed column' {
        $html = New-CaiRegistrationHtml -Report (New-FxReport -Measured $false) -Meta $script:Meta
        $html | Should -Match 'Observed usage not measured'
        ([regex]::Matches($html, '<td class="num unk">Not measured</td></tr>')).Count | Should -Be 3
        $html | Should -Not -Match '<td class="num">0</td></tr>'
        $measured = New-CaiRegistrationHtml -Report (New-FxReport -Measured $true) -Meta $script:Meta
        $measured | Should -Match '<td class="num">0</td></tr>'
        $measured | Should -Not -Match 'Observed usage not measured'
    }

    It 'HB-5: an unknown last sign-in is rendered as Unknown' {
        $html = New-CaiRegistrationHtml -Report (New-FxReport -Users @((New-FxUser -SignInKnown $false))) -Meta $script:Meta
        (ConvertFrom-Json (Get-FxData $html)).users[0].signin | Should -Be 'Unknown'
        $known = New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta
        (ConvertFrom-Json (Get-FxData $known)).users[0].signin | Should -Be '2026-12-05 08:28 UTC'
        $noRead = New-CaiRegistrationHtml -Report (New-FxReport -SignInRead $false) -Meta $script:Meta
        $noRead | Should -Match 'Last sign-in unavailable: Forbidden'
        (ConvertFrom-Json (Get-FxData $noRead)).users[0].signin | Should -Be 'Unknown'
    }

    It 'HB-6: no external hosts, no localStorage or sessionStorage' {
        foreach ($html in @(
                (New-CaiRolloutHtml -Plan (New-FxPlan) -Meta $script:Meta),
                (New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta))) {
            $html | Should -Not -Match '(?i)(https?:)?//[a-z0-9.-]+\.[a-z]{2,}'
            $html | Should -Not -Match 'localStorage|sessionStorage'
        }
    }

    It 'HB-7: the JavaScript never writes HTML' {
        foreach ($html in @(
                (New-CaiRolloutHtml -Plan (New-FxPlan) -Meta $script:Meta),
                (New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta))) {
            $js = Get-FxScript $html
            $js.Length | Should -BeGreaterThan 500
            $js | Should -Not -Match 'innerHTML|outerHTML|insertAdjacentHTML|document\.write'
            $js | Should -Match 'textContent'
        }
    }

    It 'HB-8: the rollout page shows three waves, the gate labels and the check IDs' {
        $html = New-CaiRolloutHtml -Plan (New-FxPlan) -Meta $script:Meta
        ([regex]::Matches($html, '<section class="card" id="wave-')).Count | Should -Be 3
        $html | Should -Match 'May open after manual confirmation'
        $html | Should -Match 'Wave may not open yet'
        $html | Should -Match 'Wave may open'
        $html | Should -Match 'MP\.CAI\.Emergency-01'
        $html | Should -Match 'Manual confirmation needed'
        $html | Should -Match 'An earlier wave is still closed'
        $html | Should -Match 'Conditions per policy type'
        $html | Should -Match '<span class="pill r-Investigate">Investigate</span>'
        $html | Should -Match '<span class="pill r-Passed">Passed</span>'
        $html | Should -Match '1 admins without a phishing-resistant method'
        (ConvertFrom-Json (Get-FxData $html)).drill.'w2-1'.users | Should -Be 'x@contoso.com'
    }

    It 'HB-8b: a failed user list shows the reason and never a count' {
        $plan = New-FxPlan
        $plan.Waves[1].Conditions[0].Drilldown = @{ Key = 'adminsWithoutPhishingResistant'; Users = @(); Error = 'Forbidden' }
        $html = New-CaiRolloutHtml -Plan $plan -Meta $script:Meta
        $html | Should -Match 'User list unavailable: Forbidden'
        $html | Should -Not -Match '<details'
    }

    It 'HB-9: 10,000 users stay below 15 MB' {
        $users = 1..10000 | ForEach-Object { New-FxUser -Upn "user$_@contoso.com" -Name "User $_" -Methods @('microsoftAuthenticatorPush', 'fido2SecurityKey') }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $html = New-CaiRegistrationHtml -Report (New-FxReport -Users $users) -Meta $script:Meta
        $sw.Stop()
        $bytes = [System.Text.Encoding]::UTF8.GetByteCount($html)
        Write-Host ("HB-9: 10,000 users built in {0:N1} s, {1:N2} MB" -f $sw.Elapsed.TotalSeconds, ($bytes / 1MB))
        $bytes | Should -BeLessThan (15MB)
    }

    It 'HB-10: Maester tokens for light and dark, no hex colour elsewhere' {
        foreach ($html in @(
                (New-CaiRolloutHtml -Plan (New-FxPlan) -Meta $script:Meta),
                (New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta))) {
            $html | Should -Match '(?s):root\{--mt-paper:#fff;.*--mt-canvas:#fafafa;'
            $html | Should -Match '@media \(prefers-color-scheme: dark\)\{:root\{--mt-paper:#09090b;--mt-canvas:#111113;'
            $rest = [regex]::Replace($html, '@media \(prefers-color-scheme: dark\)\{:root\{[^}]*\}\}', '')
            $rest = [regex]::Replace($rest, ':root\{[^}]*\}', '')
            $rest = $rest -replace '&#\d+;', ''
            $rest | Should -Not -Match '#[0-9a-fA-F]{3,8}\b'
            $html | Should -Not -Match 'box-shadow|gradient'
        }
    }

    It 'HB-11: no own top bar; the first visible text is the eyebrow' {
        foreach ($html in @(
                (New-CaiRolloutHtml -Plan (New-FxPlan) -Meta $script:Meta),
                (New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta))) {
            $html | Should -Not -Match 'class="topbar"'
            $html | Should -Not -Match 'CAInventory</'
            $body = [regex]::Match($html, '(?s)<body>(.*?)<script').Groups[1].Value
            ([regex]::Replace($body, '<[^>]+>', ' ') -replace '\s+', ' ').Trim() | Should -Match '^MP\.CAI\.REPORT-01 '
            $html | Should -Match '<div class="eyebrow">MP\.CAI\.REPORT-01 &middot; 6 Dec 2026, 12:41 UTC</div>'
        }
    }

    It 'HB-12: error colour only where a criterion fails' {
        $html = New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta
        $js = Get-FxScript $html
        $js | Should -Match "cell\(yn\(u\.pr\), \(!u\.pr && u\.admin\) \? 'bad' : null\)"
        $js | Should -Match "cell\(yn\(u\.mfa\), u\.mfa \? null : 'bad'\)"
        $js | Should -Match "u\.meets === false \? 'bad'"
        # The matrix is static HTML: Strength-eligible No is neutral.
        $matrix = [regex]::Match($html, '(?s)<table id="matrix">.*?</table>').Value
        $matrix | Should -Match '<td>No</td>'
        $matrix | Should -Not -Match 'class="bad"'
        # Counters: only the two problem counters, only above 0.
        $bad = New-CaiRegistrationHtml -Report (New-FxReport -Users @((New-FxUser -Admin $true -Meets $false))) -Meta $script:Meta
        ([regex]::Matches($bad, '<div class="n bad">')).Count | Should -Be 2
        $ok = New-CaiRegistrationHtml -Report (New-FxReport -Users @((New-FxUser -Admin $true -Pr $true))) -Meta $script:Meta
        $ok | Should -Not -Match '<div class="n bad">'
    }

    It 'HB-13: user table column order, scroll container, pagination and CSV guard' {
        $html = New-CaiRegistrationHtml -Report (New-FxReport) -Meta $script:Meta
        $js = Get-FxScript $html
        $labels = [regex]::Matches([regex]::Match($js, '(?s)var COLS = \[(.*?)\];').Groups[1].Value, "\['[a-z]+', '([^']+)'\]") | ForEach-Object { $_.Groups[1].Value }
        ($labels -join '|') | Should -Be 'UPN|Display name|Admin|MFA registered|Phishing-resistant|Meets minimum|Strongest|Preferred|Last successful sign-in|Registered methods'
        $html | Should -Match '<div class="tablewrap"><table id="users">'
        $js | Should -Match 'var PER = 100'
        $js | Should -Match '\^\[=\+\\-@\\t\\r\]'
        $js | Should -Match 'text/csv;charset=utf-8'
        $html | Should -Match 'Turn the page off with CAInventory\.AttachReport = false'
    }
    It 'HB-14 lets the rollout page filter conditions by status' {
        $html = New-CaiRolloutHtml -Plan (New-FxPlan) -Meta $script:Meta
        @([regex]::Matches($html, '<tr data-status="(\w+)"') | ForEach-Object { $_.Groups[1].Value }) |
            Should -Be @('ready', 'manual', 'review', 'ready', 'ready')
        $counts = @{}
        foreach ($m in [regex]::Matches($html, 'data-filter="(\w+)" aria-pressed="false">[^<]+<span class="fc">(\d+)</span>')) { $counts[$m.Groups[1].Value] = [int]$m.Groups[2].Value }
        $counts.Keys.Count | Should -Be 5
        $counts['ready'] | Should -Be 3
        $counts['manual'] | Should -Be 1
        $counts['review'] | Should -Be 1
        $counts['gap'] | Should -Be 0
        $counts['na'] | Should -Be 0
        @([regex]::Matches($html, '<p class="none" hidden>')).Count | Should -Be 4
        $html | Should -Match '<button type="button" class="btn freset" hidden>Show all</button>'
        $js = Get-FxScript $html
        $js | Should -Match 'aria-pressed'
        $js | Should -Not -Match 'innerHTML'
    }
}
