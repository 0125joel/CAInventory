function ConvertTo-CAInvHtmlText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    ([string]$Value).Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;').Replace("'", '&#39;')
}

function ConvertTo-CAInvScriptJson {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $InputObject)
    $json = ConvertTo-Json -InputObject $InputObject -Depth 20 -Compress
    # Keeps the JSON inert inside a script element: no </script>, no comment openers, no line separators.
    $json.Replace('<', '\u003c').Replace('>', '\u003e').Replace('&', '\u0026').Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')
}

function Get-CAInvReportValue {
    [CmdletBinding()]
    param([AllowNull()] $Object, [Parameter(Mandatory)][string] $Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    $Default
}

function Get-CAInvReportDate {
    [CmdletBinding()]
    [OutputType([datetime])]
    param([AllowNull()] $Value)
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc)
    }
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ($Value -and [datetime]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return [datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc)
    }
    [datetime]::UtcNow
}

function Get-CAInvReportStyle {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $dark = '--mt-paper:#09090b;--mt-canvas:#111113;--mt-subtle:#18181b;--mt-line:#27272a;--mt-line-2:#1f1f22;--mt-ink:#fafafa;--mt-ink-2:#d4d4d8;--mt-ink-3:#a1a1aa;--mt-pass:#22c55e;--mt-pass-bg:#22c55e24;--mt-pass-ink:#4ade80;--mt-fail:#ef4444;--mt-fail-bg:#ef444429;--mt-fail-ink:#f87171;--mt-skip:#52525b;--mt-skip-bg:#27272a;--mt-skip-ink:#a1a1aa;--mt-inv:#a78bfa;--mt-inv-bg:#a78bfa26;--mt-inv-ink:#c4b5fd;color-scheme:dark'
    @'
:root{--mt-paper:#fff;--mt-canvas:#fafafa;--mt-subtle:#f4f4f5;--mt-line:#e4e4e7;--mt-line-2:#f0f0f1;--mt-ink:#18181b;--mt-ink-2:#3f3f46;--mt-ink-3:#71717a;--mt-pass:#16a34a;--mt-pass-bg:#dcfce7;--mt-pass-ink:#15803d;--mt-fail:#dc2626;--mt-fail-bg:#fee2e2;--mt-fail-ink:#b91c1c;--mt-skip:#a1a1aa;--mt-skip-bg:#f4f4f5;--mt-skip-ink:#52525b;--mt-inv:#7c3aed;--mt-inv-bg:#f3e8ff;--mt-inv-ink:#6d28d9;--mt-font:ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;--mt-mono:ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace}
@media (prefers-color-scheme: dark){:root:not([data-theme=light]){@@DARK@@}}
:root[data-theme=dark]{@@DARK@@}
:root[data-theme=light]{color-scheme:light}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--mt-paper);color:var(--mt-ink);font:14px/1.5 var(--mt-font);-webkit-font-smoothing:antialiased}
button,input,select{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--mt-ink-3);outline-offset:2px;border-radius:6px}
[hidden]{display:none!important}
a{color:inherit;text-decoration:none}
code,.mono{font-family:var(--mt-mono)}
.page{padding:28px 32px 40px}
.eyebrow{font:500 11.5px/1 var(--mt-mono);letter-spacing:.08em;text-transform:uppercase;color:var(--mt-ink-3)}
h1{font-size:28px;font-weight:700;line-height:1.2;letter-spacing:-.025em;color:var(--mt-ink);margin:10px 0 8px}
h2{font-size:18px;font-weight:650;letter-spacing:-.015em;color:var(--mt-ink);margin:0}
.lead{font-size:15px;color:var(--mt-ink-2);max-width:72ch;margin:0 0 10px}
.note{font-size:12.5px;color:var(--mt-ink-3);margin:0 0 4px;max-width:96ch}
.note code{font-size:12px;color:var(--mt-ink-2)}
.head{margin-bottom:20px}
.card{border:1px solid var(--mt-line);background:var(--mt-paper);border-radius:14px;padding:20px 24px;margin-bottom:20px}
.cardhead{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:6px}
.waveno{font:600 12px var(--mt-mono);letter-spacing:.06em;color:var(--mt-ink-3)}
.intro{font-size:13.5px;color:var(--mt-ink-3);max-width:72ch;margin:0 0 16px}
.pill{white-space:nowrap;border-radius:999px;align-items:center;gap:6px;padding:2px 9px 2px 7px;font-size:12px;font-weight:600;line-height:20px;display:inline-flex}
.pill:before{content:"";background:currentColor;border-radius:99px;width:7px;height:7px}
.r-Passed,.s-pass{background:var(--mt-pass-bg);color:var(--mt-pass-ink)}
.r-Failed,.s-fail{background:var(--mt-fail-bg);color:var(--mt-fail-ink)}
.r-Investigate,.s-inv{background:var(--mt-inv-bg);color:var(--mt-inv-ink)}
.r-Skipped,.s-skip{background:var(--mt-skip-bg);color:var(--mt-skip-ink)}
.pill.out{border:1px solid var(--mt-skip);padding:1px 8px 1px 6px}
.waves{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 14px}
.waves a{flex:1 1 220px;border:1px solid var(--mt-line);border-radius:14px;padding:14px 18px;display:flex;flex-direction:column;gap:8px;align-items:flex-start}
.waves a:hover{background:var(--mt-subtle)}
.waves .t{font-size:14px;font-weight:650}
.legend{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 20px}
.flabel{font:600 11px var(--mt-mono);letter-spacing:.06em;text-transform:uppercase;color:var(--mt-ink-3);margin-right:2px}
.fbtn{font-family:inherit;border:0;cursor:pointer}
.fbtn.out{border:1px solid var(--mt-skip)}
.fbtn .fc{font-variant-numeric:tabular-nums;opacity:.75;margin-left:2px}
.fbtn:focus-visible{outline:2px solid var(--mt-ink-3);outline-offset:2px}
.legend.active .fbtn[aria-pressed=false]{opacity:.4}
.fbtn[aria-pressed=true]{outline:2px solid currentColor;outline-offset:1px}
.freset{padding:3px 10px;font-size:12px}
.none{font-size:13px;color:var(--mt-ink-3);margin:4px 0 0}
.callout{border:1px solid var(--mt-line);background:var(--mt-canvas);border-radius:12px;padding:12px 14px;font-size:13px;line-height:1.55;margin:0 0 14px;max-width:96ch;color:var(--mt-ink-2)}
.callout.fail{background:var(--mt-fail-bg);border-color:var(--mt-fail-bg);color:var(--mt-fail-ink)}
.tablewrap{border:1px solid var(--mt-line);border-radius:14px;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th{text-align:left;font:600 11px var(--mt-mono);letter-spacing:.06em;text-transform:uppercase;color:var(--mt-ink-3);border-bottom:1px solid var(--mt-line);background:var(--mt-canvas);white-space:nowrap;padding:10px 14px}
th[aria-sort]{color:var(--mt-ink)}
th.sortable{padding:0}
th.sortable button{all:unset;box-sizing:border-box;cursor:pointer;display:flex;align-items:center;gap:4px;width:100%;padding:10px 14px}
th.sortable button:focus-visible{outline:2px solid var(--mt-ink-3);outline-offset:-2px}
td{border-bottom:1px solid var(--mt-line-2);vertical-align:middle;padding:10px 14px}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--mt-subtle)}
.rollout{min-width:880px}
.rollout td{vertical-align:top}
.rollout .c-cond{width:28%}
.rollout .c-status{width:13%;white-space:nowrap}
.rollout .c-checks{width:27%;white-space:nowrap}
.cond{font-weight:600;color:var(--mt-ink)}
.why{font-weight:400;font-size:12.5px;color:var(--mt-ink-3);margin-top:3px}
.ck{display:flex;align-items:center;gap:8px;margin:0 0 6px}
.ck .mono{font-size:12px;color:var(--mt-ink-2)}
.ckn{font-size:12px;color:var(--mt-ink-3);margin:-2px 0 6px}
.obs{color:var(--mt-ink-2)}
.from{display:block;font-size:12px;color:var(--mt-ink-3);margin-top:4px}
.hint{display:block;margin-top:6px;font-size:12.5px;color:var(--mt-ink-3)}
.req{display:block;margin-top:6px;font-size:12.5px;font-weight:600;color:var(--mt-ink)}
details{margin-top:10px}
summary{cursor:pointer;font-size:12.5px;font-weight:600;color:var(--mt-ink)}
.users{margin:8px 0 0;padding-left:18px;font-size:12.5px;columns:2;column-gap:28px;font-family:var(--mt-mono)}
.users li{break-inside:avoid}
.btn,.field{border:1px solid var(--mt-line);background:var(--mt-paper);color:var(--mt-ink);border-radius:9px;white-space:nowrap}
.btn{display:inline-flex;align-items:center;gap:7px;padding:7px 11px;font-size:13px;font-weight:550}
.btn:hover{background:var(--mt-subtle)}
.btn:disabled{opacity:.4;cursor:default}
.btn:disabled:hover{background:var(--mt-paper)}
.field{padding:8px 11px;font-size:13.5px}
.dd .btn{margin-top:8px}
.counts{display:flex;flex-wrap:wrap;border:1px solid var(--mt-line);border-radius:14px;margin:0 0 20px;overflow:hidden}
.counts>div{flex:1 1 130px;padding:12px 16px;border-left:1px solid var(--mt-line)}
.counts>div:first-child{border-left:0}
.counts .n{font-size:22px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums;color:var(--mt-ink);line-height:1.2}
.counts .n.bad{color:var(--mt-fail-ink)}
.counts .l{font-size:12.5px;color:var(--mt-ink-3);line-height:1.3}
.bar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:12px 0}
.bar label.btn{cursor:pointer}
.bar .grow{flex:1 1 200px;max-width:280px}
.bar .info{color:var(--mt-ink-3);font-size:12.5px;margin-left:auto}
.pager{display:flex;gap:10px;align-items:center;justify-content:flex-end;margin-top:12px;font-size:12.5px;color:var(--mt-ink-3)}
.upn,.nowrap,#users td{white-space:nowrap}
.upn{font-family:var(--mt-mono);font-size:12.5px}
td.bad{color:var(--mt-fail-ink);font-weight:600}
td.unk,.unk{color:var(--mt-ink-3)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
th.num.sortable button{justify-content:flex-end}
.chips{display:flex;gap:4px}
.chip{border:1px solid var(--mt-line);color:var(--mt-ink-2);background:var(--mt-paper);white-space:nowrap;border-radius:999px;padding:2px 9px;font-size:12px;display:inline-block}
.chip.pr{font-weight:600;border-color:var(--mt-ink-3)}
.facts{margin:14px 0 0;font-size:12.5px;color:var(--mt-ink-3)}
.facts div{margin:0 0 3px}
.facts b{color:var(--mt-ink-2);font-weight:600}
.foot{font-size:12px;color:var(--mt-ink-3);max-width:96ch;margin:0}
.hide{display:none}
@media print{.btn,.bar,.pager,.themebtn{display:none}}
.page{position:relative}
.themebtn{position:absolute;top:20px;right:32px}
.fgroup{display:contents}
.viewbar{display:flex;gap:8px;align-items:center;margin-left:auto}
.viewbar .btn[aria-pressed=true]{background:var(--mt-ink);color:var(--mt-paper);border-color:var(--mt-ink)}
.impact{min-width:1040px}
.impact td{vertical-align:top}
.impact th{white-space:normal;vertical-align:bottom}
.impact .c-pol{min-width:260px}
.prow{cursor:pointer}
.prow.flat{cursor:default}
.pname{font-weight:600;color:var(--mt-ink);display:flex;gap:4px;align-items:flex-start}
.exp{all:unset;cursor:pointer;display:inline-block;width:14px;flex:none;color:var(--mt-ink-3);text-align:center}
.exp:focus-visible{outline:2px solid var(--mt-ink-3);outline-offset:1px;border-radius:4px}
.exp[aria-expanded=true]{transform:rotate(90deg)}
.nocaret{display:inline-block;width:14px;flex:none}
.warn{font-size:12px;font-weight:400;color:var(--mt-inv-ink);margin:4px 0 0 18px;max-width:60ch}
.small{font-size:12px;color:var(--mt-ink-2)}
.rate{display:block;font-size:11.5px;font-weight:400;color:var(--mt-ink-3);white-space:nowrap}
.rate.over{color:var(--mt-fail-ink);font-weight:600}
.impact .c-st{white-space:nowrap}
tr.over td:first-child{border-left:3px solid var(--mt-fail);padding-left:12.5px}
.detail>td{background:var(--mt-canvas)!important;padding:14px 18px 18px}
.detail table{background:var(--mt-paper);font-size:12.5px}
.detail .tablewrap{border-radius:10px;width:0;min-width:100%}
.detail th,.detail td{padding:8px 12px}
.detail tbody tr:hover td{background:var(--mt-subtle)}
.dhead{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 10px;font-size:12.5px;color:var(--mt-ink-3)}
.dhead .sp{flex:1}
.dmore{display:flex;gap:10px;align-items:center;margin-top:10px;font-size:12.5px;color:var(--mt-ink-3)}
.pills{display:flex;gap:4px;flex-wrap:wrap}
.pills .pill{max-width:240px}
.pill .t{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
'@.Replace('@@DARK@@', $dark)
}

function New-CAInvReportPage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $Title,
        [Parameter(Mandatory)][string] $Body,
        [Parameter(Mandatory)][string] $DataJson,
        [Parameter(Mandatory)][string] $Script
    )
    Write-CAInvTrace 'helper New-CAInvReportPage'
    $style = Get-CAInvReportStyle
    $safeTitle = ConvertTo-CAInvHtmlText $Title
    @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>$safeTitle</title>
<style>
$style
</style>
</head>
<body>
<main class="page">
<button type="button" class="btn themebtn" id="cainv-theme" title="This page follows the system theme by default. Maester does not pass its own theme to attached pages.">Theme: system</button>
$Body
</main>
<script type="application/json" id="cainventory-data">$DataJson</script>
<script>
(function () {
  var root = document.documentElement, btn = document.getElementById('cainv-theme');
  var modes = ['system', 'light', 'dark'], mode = 'system';
  try { var saved = localStorage.getItem('cainv-theme'); if (modes.indexOf(saved) > 0) mode = saved; } catch (e) { }
  function apply() {
    if (mode === 'system') { root.removeAttribute('data-theme'); } else { root.setAttribute('data-theme', mode); }
    btn.textContent = 'Theme: ' + mode;
  }
  btn.addEventListener('click', function () {
    mode = modes[(modes.indexOf(mode) + 1) % modes.length];
    try { localStorage.setItem('cainv-theme', mode); } catch (e) { }
    apply();
  });
  apply();
})();
</script>
<script>
$Script
</script>
</body>
</html>
"@
}

function Get-CAInvReportHeader {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $Title,
        [Parameter(Mandatory)][string] $Lead,
        [Parameter(Mandatory)] $Meta,
        [string] $ExtraNote,
        # The pages built from check verdicts share one source line; a page built from other data passes its own.
        [string] $Source = 'Statuses are measured by the same functions as the MP.CA.Inv tests in this run.'
    )
    $when = Get-CAInvReportDate (Get-CAInvReportValue $Meta 'GeneratedAt')
    $eyebrowDate = $when.ToString('d MMM yyyy, HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)
    $generated = $when.ToString("yyyy-MM-dd HH:mm 'UTC'", [System.Globalization.CultureInfo]::InvariantCulture)
    $tenant = ConvertTo-CAInvHtmlText (Get-CAInvReportValue $Meta 'TenantId' 'unknown')
    $pack = ConvertTo-CAInvHtmlText (Get-CAInvReportValue $Meta 'PackVersion' 'unknown')
    $extra = if ($ExtraNote) { ' ' + (ConvertTo-CAInvHtmlText $ExtraNote) } else { '' }
    @"
<header class="head">
<div class="eyebrow">MP.CA.Inv.REPORT-01 &middot; $(ConvertTo-CAInvHtmlText $eyebrowDate) UTC</div>
<h1>$(ConvertTo-CAInvHtmlText $Title)</h1>
<p class="lead">$(ConvertTo-CAInvHtmlText $Lead)</p>
<p class="note">Tenant <code>$tenant</code> &middot; generated $generated &middot; pack $pack</p>
<p class="note">Generated by MP.CA.Inv.Report-01 in this Maester run. $(ConvertTo-CAInvHtmlText $Source)$extra</p>
</header>
"@
}

function Get-CAInvYesNo {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Value)
    if ($Value -eq $true) { 'Yes' } elseif ($Value -eq $false) { 'No' } else { 'Unknown' }
}

function Get-CAInvOutcomeTerm {
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Status)
    switch ($Status) {
        'Ready' { 'Passed' }
        'Gap' { 'Failed' }
        'Review required' { 'Investigate' }
        default { 'Skipped' }
    }
}

function Get-CAInvRolloutScript {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    @'
(function () {
  var data = JSON.parse(document.getElementById('cainventory-data').textContent);
  var LIMIT = 200;
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text != null) { e.textContent = text; }
    return e;
  }
  function csvCell(v) {
    v = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(v)) { v = "'" + v; }
    return '"' + v.replace(/"/g, '""') + '"';
  }
  function download(name, rows) {
    var text = rows.map(function (r) { return r.map(csvCell).join(','); }).join('\r\n');
    var a = el('a');
    a.href = URL.createObjectURL(new Blob(['\ufeff' + text], { type: 'text/csv;charset=utf-8' }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }
  var legend = document.querySelector('.legend');
  var buttons = Array.prototype.slice.call(document.querySelectorAll('.fbtn'));
  var reset = document.querySelector('.freset');
  function applyFilter() {
    var chosen = buttons.filter(function (b) { return b.getAttribute('aria-pressed') === 'true'; })
      .map(function (b) { return b.getAttribute('data-filter'); });
    var active = chosen.length > 0;
    legend.classList.toggle('active', active);
    reset.hidden = !active;
    Array.prototype.forEach.call(document.querySelectorAll('.tablewrap'), function (wrap) {
      var shown = 0;
      Array.prototype.forEach.call(wrap.querySelectorAll('tbody tr[data-status]'), function (tr) {
        var show = !active || chosen.indexOf(tr.getAttribute('data-status')) >= 0;
        tr.hidden = !show;
        if (show) { shown++; }
      });
      wrap.hidden = shown === 0;
      var none = wrap.nextElementSibling;
      if (none && none.classList.contains('none')) { none.hidden = shown !== 0; }
    });
  }
  buttons.forEach(function (b) {
    b.addEventListener('click', function () {
      b.setAttribute('aria-pressed', b.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
      applyFilter();
    });
  });
  reset.addEventListener('click', function () {
    buttons.forEach(function (b) { b.setAttribute('aria-pressed', 'false'); });
    applyFilter();
  });
  Array.prototype.forEach.call(document.querySelectorAll('details[data-key]'), function (d) {
    var item = data.drill[d.getAttribute('data-key')];
    if (!item) { return; }
    d.addEventListener('toggle', function () {
      var ul = d.querySelector('ul');
      if (!d.open || ul.childNodes.length) { return; }
      item.users.slice(0, LIMIT).forEach(function (u) { ul.appendChild(el('li', null, u)); });
      if (item.users.length > LIMIT) {
        d.querySelector('.more').textContent = '+' + (item.users.length - LIMIT) + ' more, use Export CSV';
      }
    });
    d.querySelector('button').addEventListener('click', function () {
      download('cainventory-' + item.title.replace(/\W+/g, '-') + '.csv',
        [['UserPrincipalName']].concat(item.users.map(function (u) { return [u]; })));
    });
  });
})();
'@
}

function ConvertTo-CAInvRolloutTableHtml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object[]] $Conditions,
        [Parameter(Mandatory)][string] $KeyPrefix,
        [Parameter(Mandatory)][hashtable] $Drill
    )
    $describe = @{
        adminsWithoutPhishingResistant = 'admins without a phishing-resistant method'
        notMfaRegistered               = 'users not MFA registered'
    }
    $rank = @{ 'Gap' = 0; 'Review required' = 1; 'Not assessed' = 2; 'Nothing to judge' = 3; 'Ready' = 3 }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<div class="tablewrap"><table class="rollout"><thead><tr><th class="c-cond">Condition</th><th class="c-status">Status</th><th class="c-checks">Checks in this run</th><th>Observation</th></tr></thead><tbody>')
    $index = 0
    foreach ($cond in @($Conditions)) {
        $index++
        $status = [string](Get-CAInvReportValue $cond 'Status' 'Not assessed')
        $manual = [bool](Get-CAInvReportValue $cond 'Manual' $false)
        $checks = @(Get-CAInvReportValue $cond 'Checks' @())
        $drilldown = Get-CAInvReportValue $cond 'Drilldown'
        $detail = [string](Get-CAInvReportValue $cond 'Detail' '')

        if ($manual) {
            $pill = '<span class="pill s-skip out">Manual confirmation needed</span>'
        }
        else {
            $class = switch ($status) { 'Ready' { 's-pass' } 'Gap' { 's-fail' } 'Review required' { 's-inv' } default { 's-skip' } }
            $pill = '<span class="pill ' + $class + '">' + (ConvertTo-CAInvHtmlText $status) + '</span>'
        }

        $ckHtml = [System.Text.StringBuilder]::new()
        foreach ($check in $checks) {
            $id = [string](Get-CAInvReportValue $check 'CheckId' '')
            $testId = [string](Get-CAInvReportValue $check 'TestId' ('MP.CA.Inv.' + $id))
            $term = Get-CAInvOutcomeTerm ([string](Get-CAInvReportValue $check 'Status' 'Not assessed'))
            [void]$ckHtml.Append('<div class="ck"><span class="mono">' + (ConvertTo-CAInvHtmlText $testId) + '</span><span class="pill r-' + $term + '">' + $term + '</span></div>')
            if ((Get-CAInvReportValue $check 'StatusReplaced' $false) -or (Get-CAInvReportValue $check 'Inventory' $false)) {
                $note = [string](Get-CAInvReportValue $check 'Note' 'Status of this condition comes from the user list')
                [void]$ckHtml.Append('<div class="ckn">' + (ConvertTo-CAInvHtmlText $note) + '</div>')
            }
        }

        $source = $null
        if ($detail) {
            $source = $checks | Where-Object { [string](Get-CAInvReportValue $_ 'Summary' '') -eq $detail } | Select-Object -First 1
        }
        elseif ($checks.Count -gt 0) {
            $source = if ($manual) { $checks[0] } else {
                $checks | Sort-Object { $rank[[string](Get-CAInvReportValue $_ 'Status' 'Not assessed')] } | Select-Object -First 1
            }
            $detail = [string](Get-CAInvReportValue $source 'Summary' '')
        }
        $obs = [System.Text.StringBuilder]::new()
        [void]$obs.Append((ConvertTo-CAInvHtmlText $detail))
        if ($source) {
            [void]$obs.Append('<span class="from">From ' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $source 'TestId' ('MP.CA.Inv.' + (Get-CAInvReportValue $source 'CheckId' '')))) + '</span>')
        }
        elseif ($drilldown -and $null -ne (Get-CAInvReportValue $drilldown 'Users') -and -not (Get-CAInvReportValue $drilldown 'Error')) {
            [void]$obs.Append('<span class="from">From the user list</span>')
        }
        if ($manual) {
            # The note is usually part of the observation already.
            $manualNote = [string](Get-CAInvReportValue $cond 'ManualNote' 'Not measurable from the tenant. Confirm it yourself before this wave opens; it does not block the gate on its own.')
            if (-not $detail.Contains($manualNote)) { [void]$obs.Append('<span class="hint">' + (ConvertTo-CAInvHtmlText $manualNote) + '</span>') }
        }
        $requires = [string](Get-CAInvReportValue $cond 'RequiresSetting' '')
        if ($requires) { [void]$obs.Append('<span class="req">' + (ConvertTo-CAInvHtmlText $requires) + '</span>') }

        if ($drilldown) {
            $key = [string](Get-CAInvReportValue $drilldown 'Key' '')
            $title = if ($describe.ContainsKey($key)) { $describe[$key] } else { $key }
            $err = [string](Get-CAInvReportValue $drilldown 'Error' '')
            $users = @(Get-CAInvReportValue $drilldown 'Users' @() | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
            if ($err) {
                [void]$obs.Append('<span class="hint">User list unavailable: ' + (ConvertTo-CAInvHtmlText $err) + '</span>')
            }
            elseif ($users.Count -gt 0) {
                $dk = "$KeyPrefix-$index"
                $Drill[$dk] = [ordered]@{ title = $title; users = $users }
                [void]$obs.Append('<details class="dd" data-key="' + (ConvertTo-CAInvHtmlText $dk) + '"><summary>' + $users.Count + ' ' + (ConvertTo-CAInvHtmlText $title) + '</summary><ul class="users"></ul><div class="more unk"></div><button type="button" class="btn">Export CSV</button></details>')
            }
            elseif ($status -eq 'Ready' -and $detail -notmatch '^0 ') {
                [void]$obs.Append('<span class="hint">0 ' + (ConvertTo-CAInvHtmlText $title) + '</span>')
            }
        }

        $token = if ($manual) { 'manual' } else { switch ($status) { 'Ready' { 'ready' } 'Gap' { 'gap' } 'Review required' { 'review' } 'Nothing to judge' { 'nothing' } default { 'na' } } }
        [void]$sb.AppendLine('<tr data-status="' + $token + '"><td><div class="cond">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $cond 'Label' '')) + '</div><div class="why">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $cond 'Why' '')) + '</div></td><td class="c-status">' + $pill + '</td><td>' + $ckHtml.ToString() + '</td><td class="obs">' + $obs.ToString() + '</td></tr>')
    }
    [void]$sb.AppendLine('</tbody></table></div>')
    [void]$sb.AppendLine('<p class="none" hidden>No conditions with the selected status here.</p>')
    $sb.ToString()
}

function New-CAInvRolloutHtml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] $Plan,
        [Parameter(Mandatory)] $Meta,
        # Which policies the waves counted (Get-CAInvTargetSetDescription): Text, and Unmatched entries.
        [AllowNull()] $TargetSet
    )
    Write-CAInvTrace 'helper New-CAInvRolloutHtml'
    $gateLabel = @{ Open = 'Wave may open'; OpenPendingManual = 'May open after manual confirmation'; Closed = 'Wave may not open yet' }
    $gateClass = @{ Open = 's-pass'; OpenPendingManual = 's-skip out'; Closed = 's-fail' }
    $drill = @{}
    $waves = @(Get-CAInvReportValue $Plan 'Waves' @() | Sort-Object { [int](Get-CAInvReportValue $_ 'Order' 0) })

    $header = Get-CAInvReportHeader -Title 'Rollout waves' -Meta $Meta `
        -Lead 'A wave may open once every condition is Ready or Nothing to judge, and none is a Gap. Not assessed never counts as Ready.'
    # Target policy set line (TargetPolicies.ps1), kept apart from the page layout.
    if ($TargetSet) {
        $header += '<p class="callout">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $TargetSet 'Text' '')) + '</p>'
        $unmatchedSet = @(Get-CAInvReportValue $TargetSet 'Unmatched' @() | Where-Object { $_ })
        if ($unmatchedSet.Count) {
            $header += '<p class="callout fail" role="alert">Matched no policy, check CAInventory.TargetPolicyInclude and CAInventory.TargetPolicyExclude: ' + (($unmatchedSet | ForEach-Object { '<code>' + (ConvertTo-CAInvHtmlText $_) + '</code>' }) -join ', ') + '</p>'
        }
    }

    $summary = [System.Text.StringBuilder]::new()
    [void]$summary.AppendLine('<nav class="waves" aria-label="Waves">')
    $sections = [System.Text.StringBuilder]::new()
    foreach ($wave in $waves) {
        $id = ConvertTo-CAInvHtmlText (Get-CAInvReportValue $wave 'Id' '')
        $order = ConvertTo-CAInvHtmlText (Get-CAInvReportValue $wave 'Order' '')
        $name = ConvertTo-CAInvHtmlText (Get-CAInvReportValue $wave 'Name' '')
        $gate = [string](Get-CAInvReportValue $wave 'Gate' 'Closed')
        $label = if ($gateLabel.ContainsKey($gate)) { $gateLabel[$gate] } else { 'Wave may not open yet' }
        $class = if ($gateClass.ContainsKey($gate)) { $gateClass[$gate] } else { 's-fail' }
        $pill = '<span class="pill ' + $class + '">' + $label + '</span>'
        [void]$summary.AppendLine('<a href="#wave-' + $id + '"><span class="waveno">WAVE ' + $order + '</span><span class="t">' + $name + '</span>' + $pill + '</a>')
        $ooo = ''
        if (Get-CAInvReportValue $wave 'OutOfOrder' $false) {
            $ooo = '<p class="callout">An earlier wave is still closed. Opening this one first reverses the intended order.</p>'
        }
        $table = ConvertTo-CAInvRolloutTableHtml -Conditions @(Get-CAInvReportValue $wave 'Conditions' @()) -KeyPrefix ('w' + $order) -Drill $drill
        [void]$sections.AppendLine('<section class="card" id="wave-' + $id + '"><div class="cardhead"><span class="waveno">WAVE ' + $order + '</span><h2>' + $name + '</h2>' + $pill + '</div>' + $ooo + '<p class="intro">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $wave 'Intro' '')) + '</p>' + $table + '</section>')
    }
    [void]$summary.AppendLine('</nav>')

    $allConds = @(foreach ($wave in $waves) { Get-CAInvReportValue $wave 'Conditions' @() })
    $ns = Get-CAInvReportValue $Plan 'NonSequential'
    if ($ns) { $allConds += @(Get-CAInvReportValue $ns 'Conditions' @()) }
    $counts = @{ ready = 0; gap = 0; review = 0; na = 0; manual = 0; nothing = 0 }
    foreach ($cond in $allConds) {
        if ($null -eq $cond) { continue }
        $st = [string](Get-CAInvReportValue $cond 'Status' 'Not assessed')
        $tk = if ([bool](Get-CAInvReportValue $cond 'Manual' $false)) { 'manual' } else { switch ($st) { 'Ready' { 'ready' } 'Gap' { 'gap' } 'Review required' { 'review' } 'Nothing to judge' { 'nothing' } default { 'na' } } }
        $counts[$tk]++
    }
    $legend = [System.Text.StringBuilder]::new()
    [void]$legend.Append('<div class="legend" role="group" aria-label="Filter conditions by status"><span class="flabel">Show</span>')
    foreach ($f in @(@('gap', 's-fail', 'Gap'), @('review', 's-inv', 'Review required'), @('na', 's-skip', 'Not assessed'), @('manual', 's-skip out', 'Manual confirmation needed'), @('nothing', 's-skip', 'Nothing to judge'), @('ready', 's-pass', 'Ready'))) {
        [void]$legend.Append('<button type="button" class="pill fbtn ' + $f[1] + '" data-filter="' + $f[0] + '" aria-pressed="false">' + $f[2] + '<span class="fc">' + $counts[$f[0]] + '</span></button>')
    }
    [void]$legend.Append('<button type="button" class="btn freset" hidden>Show all</button></div>')
    $legend = $legend.ToString()

    $nonSeq = Get-CAInvReportValue $Plan 'NonSequential'
    $nonSeqHtml = ''
    if ($nonSeq) {
        $nsTable = ConvertTo-CAInvRolloutTableHtml -Conditions @(Get-CAInvReportValue $nonSeq 'Conditions' @()) -KeyPrefix 'ns' -Drill $drill
        $nsName = Get-CAInvReportValue $nonSeq 'Name' 'Conditions per policy type'
        $nonSeqHtml = '<section class="card" id="non-sequential"><div class="cardhead"><h2>' + (ConvertTo-CAInvHtmlText $nsName) + '</h2></div><p class="intro">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $nonSeq 'Intro' '')) + '</p>' + $nsTable + '</section>'
    }

    $footer = '<p class="foot">Statuses come from this Maester run only. A Ready condition says the check passed; it is not proof that a policy is enforced.</p>'
    $body = $header + "`n" + $summary.ToString() + $legend + "`n" + $sections.ToString() + $nonSeqHtml + "`n" + $footer
    New-CAInvReportPage -Title 'Rollout waves' -Body $body -DataJson (ConvertTo-CAInvScriptJson ([ordered]@{ drill = $drill })) -Script (Get-CAInvRolloutScript)
}

function Get-CAInvRegistrationScript {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    @'
(function () {
  var D = JSON.parse(document.getElementById('cainventory-data').textContent);
  var PER = 100;
  var page = 0, sortKey = 'upn', sortDir = 1;
  var COLS = [
    ['upn', 'UPN'], ['name', 'Display name'], ['admin', 'Admin'], ['mfa', 'MFA registered'],
    ['pr', 'Phishing-resistant'], ['meets', 'Meets minimum'], ['strongest', 'Strongest'],
    ['preferred', 'Preferred'], ['signin', 'Last successful sign-in'], ['methods', 'Registered methods']
  ];
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text != null) { e.textContent = text; }
    return e;
  }
  function $(id) { return document.getElementById(id); }
  function csvCell(v) {
    v = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(v)) { v = "'" + v; }
    return '"' + v.replace(/"/g, '""') + '"';
  }
  function download(name, rows) {
    var text = rows.map(function (r) { return r.map(csvCell).join(','); }).join('\r\n');
    var a = el('a');
    a.href = URL.createObjectURL(new Blob(['\ufeff' + text], { type: 'text/csv;charset=utf-8' }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }
  function yn(v) { return v === true ? 'Yes' : v === false ? 'No' : 'Unknown'; }
  function sortValue(u, k) {
    switch (k) {
      case 'admin': return u.admin ? 1 : 0;
      case 'mfa': return u.mfa ? 1 : 0;
      case 'pr': return u.pr === true ? 2 : u.pr === null ? 1 : 0;
      case 'meets': return u.meets === true ? 2 : u.meets === null ? 1 : 0;
      case 'methods': return u.methods.length;
      default: return String(u[k] == null ? '' : u[k]).toLowerCase();
    }
  }
  var prSet = {};
  D.prMethods.forEach(function (m) { prSet[m] = true; });

  var csvMatrix = $('csv-matrix');
  if (csvMatrix) {
    csvMatrix.addEventListener('click', function () { download('cainventory-method-matrix.csv', D.matrix); });
  }
  if (!$('users')) { return; }

  var head = document.querySelector('#users thead tr');
  var sortButtons = {};
  COLS.forEach(function (c) {
    var th = el('th', 'sortable');
    th.setAttribute('data-k', c[0]);
    var b = el('button', null, c[1]);
    b.type = 'button';
    var arrow = el('span', null, '');
    b.appendChild(arrow);
    b.addEventListener('click', function () {
      if (sortKey === c[0]) { sortDir = -sortDir; } else { sortKey = c[0]; sortDir = 1; }
      page = 0;
      render();
    });
    th.appendChild(b);
    head.appendChild(th);
    sortButtons[c[0]] = th;
  });

  var methods = {};
  D.users.forEach(function (u) { u.methods.forEach(function (m) { methods[m] = true; }); });
  var sel = $('f-method');
  Object.keys(methods).sort().forEach(function (m) {
    var o = el('option', null, m);
    o.value = m;
    sel.appendChild(o);
  });

  function filtered() {
    var q = $('q').value.trim().toLowerCase();
    var fa = $('f-admin').checked, fb = $('f-below').checked, fn = $('f-notreg').checked, fm = sel.value;
    return D.users.filter(function (u) {
      if (q && u.upn.toLowerCase().indexOf(q) < 0 && String(u.name).toLowerCase().indexOf(q) < 0) { return false; }
      if (fa && !u.admin) { return false; }
      if (fb && u.meets !== false) { return false; }
      if (fn && u.mfa !== false) { return false; }
      if (fm && u.methods.indexOf(fm) < 0) { return false; }
      return true;
    }).sort(function (a, b) {
      var x = sortValue(a, sortKey), y = sortValue(b, sortKey);
      if (x < y) { return -sortDir; }
      if (x > y) { return sortDir; }
      return a.upn < b.upn ? -1 : a.upn > b.upn ? 1 : 0;
    });
  }
  function cell(text, cls) { return el('td', cls || null, text); }
  function render() {
    COLS.forEach(function (c) {
      var th = sortButtons[c[0]];
      th.removeAttribute('aria-sort');
      th.querySelector('span').textContent = '';
      if (c[0] === sortKey) {
        th.setAttribute('aria-sort', sortDir > 0 ? 'ascending' : 'descending');
        th.querySelector('span').textContent = sortDir > 0 ? '\u2191' : '\u2193';
      }
    });
    var rows = filtered();
    var pages = Math.max(1, Math.ceil(rows.length / PER));
    if (page >= pages) { page = pages - 1; }
    var tb = document.querySelector('#users tbody');
    tb.textContent = '';
    rows.slice(page * PER, (page + 1) * PER).forEach(function (u) {
      var tr = el('tr');
      tr.appendChild(cell(u.upn, 'upn'));
      tr.appendChild(cell(u.name, u.name === 'Unknown' ? 'unk' : null));
      tr.appendChild(cell(u.admin ? 'Yes' : 'No'));
      tr.appendChild(cell(yn(u.mfa), u.mfa ? null : u.mfa === null ? 'unk' : 'bad'));
      tr.appendChild(cell(yn(u.pr), (u.pr === false && u.admin) ? 'bad' : u.pr === null ? 'unk' : null));
      tr.appendChild(cell(yn(u.meets), u.meets === false ? 'bad' : u.meets === null ? 'unk' : null));
      tr.appendChild(cell(u.strongest, u.strongest === 'None' ? 'unk' : null));
      tr.appendChild(cell(u.preferred, (u.preferred === 'Unknown' || u.preferred === 'None') ? 'unk' : null));
      tr.appendChild(cell(u.signin, u.signin === 'Unknown' ? 'nowrap unk' : 'nowrap'));
      var m = el('td');
      if (!u.methods.length) {
        m.appendChild(el('span', 'unk', 'None'));
      } else {
        var chips = el('div', 'chips');
        u.methods.forEach(function (x) { chips.appendChild(el('span', 'chip' + (prSet[x] ? ' pr' : ''), x)); });
        m.appendChild(chips);
      }
      tr.appendChild(m);
      tb.appendChild(tr);
    });
    $('shown').textContent = rows.length + ' of ' + D.users.length + ' users';
    $('pageinfo').textContent = 'Page ' + (page + 1) + ' of ' + pages;
    $('prev').disabled = page === 0;
    $('next').disabled = page >= pages - 1;
  }
  ['q', 'f-admin', 'f-below', 'f-notreg', 'f-method'].forEach(function (id) {
    $(id).addEventListener('input', function () { page = 0; render(); });
  });
  $('prev').addEventListener('click', function () { page--; render(); });
  $('next').addEventListener('click', function () { page++; render(); });
  $('csv-users').addEventListener('click', function () {
    download('cainventory-users.csv', [COLS.map(function (c) { return c[1]; })].concat(filtered().map(function (u) {
      return [u.upn, u.name, yn(u.admin), yn(u.mfa), yn(u.pr), yn(u.meets), u.strongest, u.preferred, u.signin, u.methods.join('; ')];
    })));
  });
  render();
})();
'@
}

function Get-CAInvRegistrationUsersData {
    [CmdletBinding()]
    param([AllowNull()][object[]] $Users, [bool] $SignInRead)
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($user in @($Users)) {
        if ($null -eq $user) { continue }
        $name = if (-not $SignInRead) { 'Unknown' } else { [string](Get-CAInvReportValue $user 'DisplayName' '') }
        $strongest = [string](Get-CAInvReportValue $user 'StrongestMethod' '')
        $preferred = if (-not (Get-CAInvReportValue $user 'DefaultMethodKnown' $true)) { 'Unknown' }
        else { $d = [string](Get-CAInvReportValue $user 'DefaultMethod' ''); if ($d) { $d } else { 'None' } }
        $signin = 'Unknown'
        $last = Get-CAInvReportValue $user 'LastSuccessfulSignIn'
        if ($SignInRead -and (Get-CAInvReportValue $user 'LastSuccessfulSignInKnown' $false) -and $last) {
            $signin = (Get-CAInvReportDate $last).ToString("yyyy-MM-dd HH:mm 'UTC'", $inv)
        }
        $meets = Get-CAInvReportValue $user 'MeetsMinimum'
        $pr = Get-CAInvReportValue $user 'PhishingResistant'
        $pr = if ($null -eq $pr) { $null } else { [bool]$pr }
        [ordered]@{
            upn       = [string](Get-CAInvReportValue $user 'UserPrincipalName' '')
            name      = $name
            admin     = [bool](Get-CAInvReportValue $user 'IsAdmin' $false)
            # Unknown (null) when the external MFA of a user that is not registered could not be read (E31): not No.
            mfa       = if ([bool](Get-CAInvReportValue $user 'MfaRegistered' $false)) { $true } elseif ([string](Get-CAInvReportValue $user 'ExternalMfaUnknown' '')) { $null } else { $false }
            pr        = $pr
            meets     = if ($null -eq $meets) { $null } else { [bool]$meets }
            strongest = if ($strongest) { $strongest } else { 'None' }
            preferred = $preferred
            signin    = $signin
            methods   = @(Get-CAInvReportValue $user 'Methods' @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
    }
}

function New-CAInvRegistrationHtml {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Report, [Parameter(Mandatory)] $Meta)
    Write-CAInvTrace 'helper New-CAInvRegistrationHtml'
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $usersError = [string](Get-CAInvReportValue $Report 'UsersError' '')
    $signIn = Get-CAInvReportValue $Report 'SignIn'
    $signInRead = [bool](Get-CAInvReportValue $signIn 'Read' $false)
    $matrix = Get-CAInvReportValue $Report 'Matrix'
    $usage = Get-CAInvReportValue $matrix 'Usage'
    $measured = [bool](Get-CAInvReportValue $usage 'Measured' $false)

    $header = Get-CAInvReportHeader -Title 'Registration & methods' -Meta $Meta `
        -Lead 'Who has registered which authentication methods, and how the methods are used across the tenant.' `
        -ExtraNote 'Guests and directory-synchronization accounts are left out. The registration report has latency.'

    $banners = [System.Text.StringBuilder]::new()
    if ($usersError) {
        [void]$banners.AppendLine('<div class="callout fail" role="alert">User registration could not be read: ' + (ConvertTo-CAInvHtmlText $usersError) + '</div>')
    }
    if (-not $signInRead) {
        $reason = [string](Get-CAInvReportValue $signIn 'Reason' 'Unknown')
        [void]$banners.AppendLine('<div class="callout">Last sign-in unavailable: ' + (ConvertTo-CAInvHtmlText $reason) + '</div>')
    }
    if (-not $measured) {
        $reason = [string](Get-CAInvReportValue $usage 'Reason' '')
        if (-not $reason -or $reason -match '(?i)CA\.Inv\.LogAnalytics|not connected|connector|connection') { $reason = 'Not measured - Log Analytics not reachable (connect Azure)' }
        [void]$banners.AppendLine('<div class="callout">Observed usage not measured: ' + (ConvertTo-CAInvHtmlText $reason) + '</div>')
    }
    $matrixError = [string](Get-CAInvReportValue $matrix 'Error' '')
    if ($matrixError) {
        [void]$banners.AppendLine('<div class="callout fail" role="alert">Method matrix could not be read: ' + (ConvertTo-CAInvHtmlText $matrixError) + '</div>')
    }
    $externalMfa = Get-CAInvReportValue $Report 'ExternalMfa'
    $externalUnknown = [int](Get-CAInvReportValue $externalMfa 'Unknown' 0)
    if ($externalUnknown -gt 0) {
        [void]$banners.AppendLine('<div class="callout fail" role="alert">External MFA of ' + (Format-CAInvCount $externalUnknown 'user') + ' could not be read: ' + (ConvertTo-CAInvHtmlText ([string](Get-CAInvReportValue $externalMfa 'Reason' '')).TrimEnd('.')) + '. They are shown as unknown, not as not registered.</div>')
    }

    $users = @()
    $usersHtml = ''
    $countsHtml = ''
    if (-not $usersError) {
        $users = @(Get-CAInvRegistrationUsersData -Users @(Get-CAInvReportValue $Report 'Users' @()) -SignInRead $signInRead)
        $n = @{
            members = $users.Count
            admins  = @($users | Where-Object { $_.admin }).Count
            mfa     = @($users | Where-Object { $_.mfa }).Count
            pr      = @($users | Where-Object { $_.pr -eq $true }).Count
            adminNoPr = @($users | Where-Object { $_.admin -and $_.pr -eq $false }).Count
            adminPrUnknown = @($users | Where-Object { $_.admin -and $null -eq $_.pr }).Count
            below   = @($users | Where-Object { $_.meets -eq $false }).Count
            unknown = @($users | Where-Object { $null -eq $_.meets }).Count
        }
        $tiles = @(
            @($n.members, 'members', $false), @($n.admins, 'admins', $false), @($n.mfa, 'MFA registered', $false),
            @($n.pr, 'phishing-resistant', $false), @($n.adminNoPr, 'admins without phishing-resistant', $true),
            @($n.below, 'below minimum', $true), @($n.unknown, 'minimum unknown', $false)
        )
        if ($n.adminPrUnknown -gt 0) { $tiles += , @($n.adminPrUnknown, 'admins phishing-resistant unknown', $false) }
        $sbc = [System.Text.StringBuilder]::new()
        [void]$sbc.Append('<div class="counts" aria-label="Counts">')
        foreach ($t in $tiles) {
            $cls = if ($t[2] -and [int]$t[0] -gt 0) { 'n bad' } else { 'n' }
            [void]$sbc.Append('<div><div class="' + $cls + '">' + ([int]$t[0]).ToString($inv) + '</div><div class="l">' + (ConvertTo-CAInvHtmlText $t[1]) + '</div></div>')
        }
        [void]$sbc.Append('</div>')
        $countsHtml = $sbc.ToString()
        $usersHtml = @'
<section class="card" id="users-section">
<div class="cardhead"><h2>Users</h2></div>
<div class="bar">
<input id="q" class="field grow" type="search" placeholder="Search UPN or name" aria-label="Search UPN or name">
<label class="btn"><input id="f-admin" type="checkbox"> Admins only</label>
<label class="btn"><input id="f-below" type="checkbox"> Below minimum</label>
<label class="btn"><input id="f-notreg" type="checkbox"> Not MFA registered</label>
<select id="f-method" class="field" aria-label="Registered method"><option value="">Any method</option></select>
<button id="csv-users" type="button" class="btn">Export CSV</button>
<span id="shown" class="info"></span>
</div>
<div class="tablewrap"><table id="users"><thead><tr></tr></thead><tbody></tbody></table></div>
<div class="pager"><button id="prev" type="button" class="btn">Previous</button><span id="pageinfo"></span><button id="next" type="button" class="btn">Next</button></div>
</section>
'@
    }

    $matrixHtml = ''
    $matrixCsv = @()
    if (-not $matrixError) {
        $rows = @(Get-CAInvReportValue $matrix 'Rows' @())
        $matrixCsv = @(, @('Method', 'State', 'Registered users', 'Preferred by', 'Strength-eligible', 'Observed sign-ins'))
        $sbm = [System.Text.StringBuilder]::new()
        [void]$sbm.Append('<div class="tablewrap"><table id="matrix"><thead><tr><th>Method</th><th>State</th><th class="num">Registered users</th><th class="num">Preferred by</th><th>Strength-eligible</th><th class="num">Observed sign-ins</th></tr></thead><tbody>')
        foreach ($row in $rows) {
            $observed = Get-CAInvReportValue $row 'Observed'
            $obsText = if ($null -ne $observed) { ([long]$observed).ToString('N0', $inv) } elseif (-not $measured) { 'Not measured' } else { 'Unknown' }
            $obsClass = if ($null -ne $observed) { 'num' } else { 'num unk' }
            $obsTitle = if ($null -eq $observed -and $measured) { ' title="Unknown, unmapped usage present"' } else { '' }
            $state = [string](Get-CAInvReportValue $row 'State' '')
            $method = [string](Get-CAInvReportValue $row 'Method' '')
            # The same words as in Auth-05.
            $eligible = if ($method -eq 'password') { 'Only with a second method' } elseif ($method -eq 'x509Certificate' -and $null -eq (Get-CAInvReportValue $row 'StrengthEligible')) { 'Depends on the certificate rules' } else { Get-CAInvYesNo (Get-CAInvReportValue $row 'StrengthEligible') }
            # External MFA is not in the registration report (Learn), so its number is not known.
            $registered = Get-CAInvReportValue $row 'RegisteredUsers' $null
            $registeredText = if ($null -eq $registered) { 'Not in the report' } else { ([long]$registered).ToString('N0', $inv) }
            $default = [long](Get-CAInvReportValue $row 'DefaultUsers' 0)
            $method = [string](Get-CAInvReportValue $row 'Method' '')
            [void]$sbm.Append('<tr><td class="upn">' + (ConvertTo-CAInvHtmlText $method) + '</td><td' + $(if ($state -eq 'enabled') { '' } else { ' class="unk"' }) + '>' + (ConvertTo-CAInvHtmlText $state) + '</td><td class="' + $(if ($null -eq $registered) { 'num unk' } else { 'num' }) + '">' + $registeredText + '</td><td class="num">' + $default.ToString('N0', $inv) + '</td><td' + $(if ($eligible -eq 'Unknown') { ' class="unk"' } else { '' }) + '>' + $eligible + '</td><td class="' + $obsClass + '"' + $obsTitle + '>' + $obsText + '</td></tr>')
            $matrixCsv += , @($method, $state, $(if ($null -eq $registered) { $registeredText } else { [string][long]$registered }), [string]$default, $eligible, $(if ($null -ne $observed) { [string][long]$observed } else { $obsText }))
        }
        [void]$sbm.Append('</tbody></table></div>')

        $facts = [System.Text.StringBuilder]::new()
        [void]$facts.Append('<div class="facts">')
        $days = Get-CAInvReportValue $usage 'WindowDays'
        $windowText = if ($measured -and $days) { "$days days from Log Analytics." } else { 'not measured.' }
        [void]$facts.Append('<div><b>Window:</b> ' + (ConvertTo-CAInvHtmlText $windowText) + '</div>')
        $gapNote = [string](Get-CAInvReportValue $usage 'GapNote' '')
        if ($gapNote) { [void]$facts.Append('<div><b>Log Analytics gaps:</b> ' + (ConvertTo-CAInvHtmlText $gapNote.Trim()) + '</div>') }
        $unknown = @(Get-CAInvReportValue $matrix 'UnknownMethods' @() | Where-Object { $_ })
        [void]$facts.Append('<div><b>Unknown method names in the logs:</b> ' + $(if ($unknown.Count) { ConvertTo-CAInvHtmlText ($unknown -join ', ') } else { 'none' }) + '.</div>')
        $unmatched = @(Get-CAInvReportValue $matrix 'UnmatchedUsage' @() | Where-Object { $_ })
        $unmatchedText = if ($unmatched.Count) {
            ($unmatched | ForEach-Object { "$(Get-CAInvReportValue $_ 'Method') ($(Get-CAInvReportValue $_ 'Observed'))" }) -join ', '
        }
        else { 'none' }
        [void]$facts.Append('<div><b>Observed without a policy row:</b> ' + (ConvertTo-CAInvHtmlText $unmatchedText) + '.</div>')
        [void]$facts.Append('<div><b>Users without a preferred-method field:</b> ' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $matrix 'UsersWithoutPreferredMethodField' 0)) + '.</div>')
        [void]$facts.Append('<div><b>Policy migration state:</b> ' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $matrix 'MigrationState' 'unknown')) + '.</div>')
        [void]$facts.Append('</div>')
        $matrixHtml = '<section class="card" id="matrix-section"><div class="cardhead"><h2>Method matrix</h2></div><div class="bar"><button id="csv-matrix" type="button" class="btn">Export CSV</button></div>' + $sbm.ToString() + $facts.ToString() + '</section>'
    }

    $footer = '<p class="foot">This page lists every member user with admin status and methods; treat the Maester report as confidential. Turn the page off with CAInventory.AttachReport = false.</p>'
    $body = $header + "`n" + $banners.ToString() + $countsHtml + "`n" + $usersHtml + "`n" + $matrixHtml + "`n" + $footer

    $data = [ordered]@{
        users     = @($users)
        prMethods = @('fido2SecurityKey', 'windowsHelloForBusiness', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator', 'certificateBasedAuthentication', 'x509CertificateMultiFactor')
        matrix    = @($matrixCsv)
    }
    New-CAInvReportPage -Title 'Registration & methods' -Body $body -DataJson (ConvertTo-CAInvScriptJson $data) -Script (Get-CAInvRegistrationScript)
}
