function Get-CAInvPolicyImpactScript {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    @'
(function () {
  var D = JSON.parse(document.getElementById('cainventory-data').textContent);
  var STEP = 200, PER = 100;
  // User tuple: 0 upn, 1 userId, 2 result, 3 interactive, 4 non-interactive, 5 top app, 6 client, 7 last seen, 8 reason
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
  function fileName(s) { return 'cainventory-impact-' + String(s).replace(/\W+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80) + '.csv'; }
  function fmt(n) { return Number(n).toLocaleString('en-US'); }
  var RANK = { block: 0, prompt: 1, unknown: 2 };
  function resultLabel(r, on) {
    if (r === 'block') { return [on ? 'Blocked' : 'Would block', 's-fail']; }
    if (r === 'prompt') { return ['Would prompt', 's-inv']; }
    return ['Unknown result', 's-inv out'];
  }
  function pill(label, cls, title) {
    var p = el('span', 'pill ' + cls);
    p.appendChild(el('span', 't', label));
    if (title) { p.title = title; }
    return p;
  }
  function sortedUsers(p) {
    if (!p.sorted) {
      p.users.sort(function (x, y) {
        return (RANK[x[2]] - RANK[y[2]]) || ((y[3] + y[4]) - (x[3] + x[4])) || (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0);
      });
      p.sorted = true;
    }
    return p.users;
  }
  var USER_HEAD = ['User', 'User ID', 'Result', 'Likely reason', 'Interactive', 'Non-interactive', 'Top app', 'Client', 'Last sign-in (UTC)'];

  // Policy view: detail rows are built on first expand and filled in steps of STEP users.
  var table = $('pol');
  var tbody = table ? table.querySelector('tbody') : null;
  var cols = table ? table.querySelectorAll('thead th').length : 1;
  function buildDetail(tr, p) {
    var on = p.on;
    var dr = el('tr', 'detail');
    dr.setAttribute('data-group', tr.getAttribute('data-group'));
    var td = el('td');
    td.colSpan = cols;
    var head = el('div', 'dhead');
    var nb = 0, np = 0, nu = 0;
    p.users.forEach(function (u) { if (u[2] === 'block') { nb++; } else if (u[2] === 'prompt') { np++; } else { nu++; } });
    var parts = [fmt(p.users.length) + ' users'];
    parts.push(fmt(nb) + (on ? ' blocked' : ' would be blocked'));
    if (!on) { parts.push(fmt(np) + ' would be prompted'); }
    if (nu) { parts.push(fmt(nu) + ' with an unknown result'); }
    head.appendChild(el('span', null, parts.join(' \u00b7 ')));
    head.appendChild(el('span', 'sp'));
    var csv = el('button', 'btn', 'Download CSV');
    csv.type = 'button';
    csv.addEventListener('click', function (e) {
      e.stopPropagation();
      download(fileName(p.name), [USER_HEAD].concat(sortedUsers(p).map(function (u) {
        return [u[0], u[1], resultLabel(u[2], on)[0], u[8], u[3], u[4], u[5], u[6], u[7]];
      })));
    });
    head.appendChild(csv);
    td.appendChild(head);
    var wrap = el('div', 'tablewrap');
    var t = el('table', 'inner');
    var thead = el('thead'), hr = el('tr');
    [['User'], ['Result'], ['Likely reason'], ['Interactive', 'num'], ['Non-interactive', 'num'], ['Top app'], ['Client'], ['Last (UTC)']].forEach(function (c) {
      hr.appendChild(el('th', c[1] || null, c[0]));
    });
    thead.appendChild(hr);
    t.appendChild(thead);
    var b = el('tbody');
    t.appendChild(b);
    wrap.appendChild(t);
    td.appendChild(wrap);
    var more = el('div', 'dmore');
    var info = el('span');
    var mb = el('button', 'btn', 'Show ' + STEP + ' more');
    mb.type = 'button';
    more.appendChild(info);
    more.appendChild(mb);
    td.appendChild(more);
    dr.appendChild(td);
    var shown = 0, list = sortedUsers(p);
    function fill() {
      list.slice(shown, shown + STEP).forEach(function (u) {
        var r = el('tr');
        r.appendChild(el('td', 'upn', u[0]));
        var rc = el('td', 'nowrap');
        var rl = resultLabel(u[2], on);
        rc.appendChild(pill(rl[0], rl[1]));
        r.appendChild(rc);
        r.appendChild(el('td', u[8] ? 'small' : 'unk', u[8] || 'Unknown'));
        r.appendChild(el('td', 'num' + (u[3] ? '' : ' unk'), fmt(u[3])));
        r.appendChild(el('td', 'num' + (u[4] ? '' : ' unk'), fmt(u[4])));
        r.appendChild(el('td', u[5] ? 'small' : 'unk', u[5] || 'Unknown'));
        r.appendChild(el('td', u[6] ? 'small nowrap' : 'unk', u[6] || 'Unknown'));
        r.appendChild(el('td', 'nowrap small', u[7] || 'Unknown'));
        b.appendChild(r);
      });
      shown = Math.min(list.length, shown + STEP);
      info.textContent = 'Showing ' + fmt(shown) + ' of ' + fmt(list.length) + (shown < list.length ? '. The CSV has all users.' : '');
      mb.hidden = shown >= list.length;
      more.hidden = list.length <= STEP;
    }
    mb.addEventListener('click', function (e) { e.stopPropagation(); fill(); });
    fill();
    return dr;
  }
  if (tbody) {
    Array.prototype.forEach.call(tbody.querySelectorAll('tr.prow'), function (tr) {
      var p = D.policies[+tr.getAttribute('data-i')];
      var btn = tr.querySelector('.exp');
      if (!p || !btn || !p.users.length) { return; }
      var dr = null;
      function toggle() {
        var open = btn.getAttribute('aria-expanded') !== 'true';
        if (open && !dr) {
          dr = buildDetail(tr, p);
          tr.parentNode.insertBefore(dr, tr.nextSibling);
        }
        dr.hidden = !open;
        btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      }
      btn.addEventListener('click', function (e) { e.stopPropagation(); toggle(); });
      tr.addEventListener('click', function (e) {
        if (e.target.closest('a,button,input')) { return; }
        toggle();
      });
    });
  }

  // Status filter
  var legend = $('filters');
  var fbuttons = Array.prototype.slice.call(document.querySelectorAll('#filters .fbtn'));
  var freset = $('freset');
  function applyFilter() {
    var chosen = fbuttons.filter(function (b) { return b.getAttribute('aria-pressed') === 'true'; })
      .map(function (b) { return b.getAttribute('data-filter'); });
    var active = chosen.length > 0;
    legend.classList.toggle('active', active);
    freset.hidden = !active;
    var shown = 0;
    Array.prototype.forEach.call(tbody.children, function (tr) {
      var g = tr.getAttribute('data-group');
      var show = !active || chosen.indexOf(g) >= 0;
      if (tr.classList.contains('detail')) {
        tr.classList.toggle('hide', !show);
      } else {
        tr.hidden = !show;
        if (show) { shown++; }
      }
    });
    $('polnone').hidden = shown !== 0;
  }
  if (legend && tbody && freset) {
    fbuttons.forEach(function (b) {
      b.addEventListener('click', function () {
        b.setAttribute('aria-pressed', b.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
        applyFilter();
      });
    });
    freset.addEventListener('click', function () {
      fbuttons.forEach(function (b) { b.setAttribute('aria-pressed', 'false'); });
      applyFilter();
    });
  }

  // Per-user view, aggregated across policies; rendered on first open and paged.
  var byUser = null, upage = 0;
  function aggregate() {
    var map = {}, list = [];
    D.policies.forEach(function (p) {
      p.users.forEach(function (u) {
        var key = (u[1] || u[0]).toLowerCase();
        var x = map[key];
        if (!x) { x = map[key] = { upn: u[0], b: [], p: [], u: [], last: '' }; list.push(x); }
        (u[2] === 'block' ? x.b : u[2] === 'prompt' ? x.p : x.u).push(p);
        if (u[7] && u[7] > x.last) { x.last = u[7]; }
      });
    });
    list.sort(function (a, b) {
      return (b.b.length - a.b.length) || (b.p.length - a.p.length) || (b.u.length - a.u.length) || (a.upn.toLowerCase() < b.upn.toLowerCase() ? -1 : 1);
    });
    return list;
  }
  function filteredUsers() {
    var q = $('q').value.trim().toLowerCase();
    if (!q) { return byUser; }
    return byUser.filter(function (x) {
      return x.upn.toLowerCase().indexOf(q) >= 0 || x.b.concat(x.p, x.u).some(function (p) { return p.name.toLowerCase().indexOf(q) >= 0; });
    });
  }
  function renderUsers() {
    var rows = filteredUsers();
    var pages = Math.max(1, Math.ceil(rows.length / PER));
    if (upage >= pages) { upage = pages - 1; }
    var tb = document.querySelector('#usr tbody');
    tb.textContent = '';
    rows.slice(upage * PER, (upage + 1) * PER).forEach(function (x) {
      var tr = el('tr');
      tr.appendChild(el('td', 'upn', x.upn));
      tr.appendChild(el('td', 'num' + (x.b.length ? ' bad' : ''), x.b.length));
      tr.appendChild(el('td', 'num' + (x.p.length ? '' : ' unk'), x.p.length));
      var c = el('td'), ch = el('div', 'pills');
      x.b.forEach(function (p) { ch.appendChild(pill(p.name, 's-fail', p.name + (p.on ? ' (blocked)' : ' (would block)'))); });
      x.p.forEach(function (p) { ch.appendChild(pill(p.name, 's-inv', p.name + ' (would prompt)')); });
      x.u.forEach(function (p) { ch.appendChild(pill(p.name, 's-inv out', p.name + ' (unknown result)')); });
      c.appendChild(ch);
      tr.appendChild(c);
      tr.appendChild(el('td', 'nowrap' + (x.last ? '' : ' unk'), x.last || 'Unknown'));
      tb.appendChild(tr);
    });
    $('usrnone').hidden = rows.length !== 0;
    document.querySelector('#usrview .tablewrap').hidden = rows.length === 0;
    document.querySelector('#usrview .pager').hidden = pages < 2;
    $('uinfo').textContent = fmt(rows.length) + ' of ' + fmt(byUser.length) + ' users affected by at least one policy';
    $('upageinfo').textContent = 'Page ' + (upage + 1) + ' of ' + pages;
    $('uprev').disabled = upage === 0;
    $('unext').disabled = upage >= pages - 1;
  }
  var vp = $('v-pol'), vu = $('v-usr');
  function view(users) {
    if (users && !byUser) { byUser = aggregate(); renderUsers(); }
    $('polview').hidden = users;
    $('usrview').hidden = !users;
    if (legend) { legend.querySelector('.fgroup').hidden = users; }
    vp.setAttribute('aria-pressed', users ? 'false' : 'true');
    vu.setAttribute('aria-pressed', users ? 'true' : 'false');
  }
  if (vp && vu) {
    vp.addEventListener('click', function () { view(false); });
    vu.addEventListener('click', function () { view(true); });
    $('q').addEventListener('input', function () { upage = 0; renderUsers(); });
    $('uprev').addEventListener('click', function () { upage--; renderUsers(); });
    $('unext').addEventListener('click', function () { upage++; renderUsers(); });
    $('csvu').addEventListener('click', function () {
      download('cainventory-impact-users.csv', [['User', 'Policies that (would) block', 'Policies that would prompt', 'Policies with an unknown result', '(Would) block', 'Would prompt', 'Unknown result', 'Last affected sign-in (UTC)']].concat(filteredUsers().map(function (x) {
        function names(a) { return a.map(function (p) { return p.name; }).join('; '); }
        return [x.upn, x.b.length, x.p.length, x.u.length, names(x.b), names(x.p), names(x.u), x.last];
      })));
    });
  }
})();
'@
}

function Get-CAInvPolicyImpactStatus {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([string] $Status, [string] $State, [AllowNull()] [object] $ReportOnlyDays, [int] $MinimumDays = 14)
    # Returns label, pill class, filter group and sort rank for a policy status.
    switch ($Status) {
        'block' { @{ Label = $(if ($State -eq 'enabled') { 'Blocked' } else { 'Would block' }); Class = 's-fail'; Group = 'block'; Rank = 0 } }
        'prompt' { @{ Label = 'Would prompt'; Class = 's-inv'; Group = 'prompt'; Rank = 1 } }
        'unknown' { @{ Label = 'Unknown result'; Class = 's-inv out'; Group = 'unknown'; Rank = 2 } }
        'reportonlyshort' { @{ Label = "Report-only for $([int]$ReportOnlyDays) of $MinimumDays days: too short to judge"; Class = 's-skip out'; Group = 'nodata'; Rank = 3 } }
        'reportonlynostart' { @{ Label = 'Report-only start could not be determined: too short to judge'; Class = 's-skip out'; Group = 'nodata'; Rank = 3 } }
        'short' { @{ Label = 'Too little data'; Class = 's-skip out'; Group = 'nodata'; Rank = 3 } }
        'appprotection' { @{ Label = 'App protection: not testable in report-only'; Class = 's-inv out'; Group = 'unknown'; Rank = 2 } }
        'notest' { @{ Label = 'Cannot be tested in report-only'; Class = 's-skip out'; Group = 'nodata'; Rank = 4 } }
        'workload' { @{ Label = 'No data: workload identity policy'; Class = 's-skip out'; Group = 'nodata'; Rank = 5 } }
        'none' { @{ Label = 'No impact seen'; Class = 's-pass'; Group = 'none'; Rank = 6 } }
        'off' { @{ Label = 'Off: no data'; Class = 's-skip out'; Group = 'nodata'; Rank = 7 } }
        default { @{ Label = 'Unknown result'; Class = 's-inv out'; Group = 'unknown'; Rank = 2 } }
    }
}

function Format-CAInvDuration {
    [CmdletBinding()]
    [OutputType([string])]
    param([double] $Seconds)
    $total = [int][math]::Round($Seconds)
    if ($total -lt 60) { return "$total s" }
    $h = [int][math]::Floor($total / 3600)
    $m = [int][math]::Floor(($total % 3600) / 60)
    $s = $total % 60
    if ($h -gt 0) { return "$h h $m min" }
    "$m min $s s"
}

function Format-CAInvReportDay {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Value)
    if ($null -eq $Value -or '' -eq $Value) { return $null }
    (Get-CAInvReportDate $Value).ToString('d MMM yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Format-CAInvReportNumber {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Value)
    ([long]$Value).ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-CAInvPolicyImpactGapLine {
    <#
    .SYNOPSIS
    The line under the Log Analytics detail that names the periods read from Defender or Graph, and the daily cap times.
    .DESCRIPTION
    Empty without gaps: a window the workspace holds in full needs no explanation. At most 10 periods and 10 daily cap
    times are named; the rest are counted. A period without any sign-in in Graph is marked as such.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Window)
    $culture = [cultureinfo]::InvariantCulture
    $gaps = @(Get-CAInvReportValue $Window 'NonInteractiveGraphGaps' @())
    if ($gaps.Count -eq 0) { return $null }
    $text = ''
    foreach ($source in 'Microsoft Defender', 'Graph') {
        $periods = @(foreach ($gap in $gaps) {
                $gapSource = if ([string](Get-CAInvReportValue $gap 'Source' 'Graph') -eq 'Defender') { 'Microsoft Defender' } else { 'Graph' }
                if ($gapSource -ne $source) { continue }
                $gapFrom = Get-CAInvReportDate (Get-CAInvReportValue $gap 'From')
                $gapTo = Get-CAInvReportDate (Get-CAInvReportValue $gap 'To')
                $line = (ConvertTo-CAInvHtmlText ($gapFrom.ToString('d MMM yyyy HH:mm', $culture))) + ' to ' + (ConvertTo-CAInvHtmlText ($gapTo.ToString('d MMM yyyy HH:mm', $culture))) + ' UTC'
                if ([long](Get-CAInvReportValue $gap 'SignIns' 0) -eq 0) { $line += " (no sign-ins in $source either)" }
                $line
            })
        if ($periods.Count -eq 0) { continue }
        $text += $(if ($text) { ' <b>And from ' + $source + ':</b> ' } else { '<b>Log Analytics misses part of the window, so these periods were read from ' + $source + ':</b> ' })
        $text += @($periods | Select-Object -First 10) -join '; '
        if ($periods.Count -gt 10) { $text += '; and ' + ($periods.Count - 10) + ' more' }
        $text += '.'
        if ($source -eq 'Microsoft Defender') { $text += ' Parts of ten minutes, spread over these periods, come from Graph as a check.' }
    }
    $reason = [string](Get-CAInvReportValue $Window 'NonInteractiveDefenderReason' '')
    if ($reason) { $text += ' Microsoft Defender could not be used for every period: ' + (ConvertTo-CAInvHtmlText $reason.TrimEnd('.')) + '.' }
    $capped = @(foreach ($value in @(Get-CAInvReportValue $Window 'NonInteractiveDailyCap' @())) {
            $capTime = Get-CAInvReportDate $value
            if ($capTime) { $capTime }
        })
    if ($capped.Count -gt 0) {
        $times = @($capped | Select-Object -First 10 | ForEach-Object { (ConvertTo-CAInvHtmlText ($_.ToString('d MMM yyyy HH:mm', $culture))) + ' UTC' })
        $capText = ' The daily cap of the workspace was reached on ' + ($times -join ', ')
        if ($capped.Count -gt 10) { $capText += ', and ' + ($capped.Count - 10) + ' more' }
        $text += $capText + '; Log Analytics then stops collecting until its reset time.'
    }
    '<div>' + $text + '</div>'
}

function New-CAInvPolicyImpactHtml {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Model, [Parameter(Mandatory)] $Meta)
    Write-CAInvTrace 'helper New-CAInvPolicyImpactHtml'
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $now = Get-CAInvReportDate (Get-CAInvReportValue $Meta 'GeneratedAt')
    $scope = Get-CAInvReportValue $Model 'Scope'
    $window = Get-CAInvReportValue $Model 'Window'
    $readError = [string](Get-CAInvReportValue $Model 'Error' '')
    $threshold = Get-CAInvReportValue $Model 'BlockThresholdPercent'
    $threshold = if ($null -eq $threshold) { 10.0 } else { [double]$threshold }
    $thresholdText = $threshold.ToString('0.##', $inv)
    $minimumDays = Get-CAInvReportValue $Model 'ReportOnlyMinimumDays'
    $minimumDays = if ($null -eq $minimumDays) { 14 } else { [int]$minimumDays }

    $header = Get-CAInvReportHeader -Title 'Policy impact' -Meta $Meta `
        -Source 'Results come from the Conditional Access results in the Entra sign-in logs, not from the MP.CA.Inv tests.' `
        -Lead 'Per policy in your target set: which users it blocked (On) or would have blocked or prompted (Report-only), from the interactive and non-interactive sign-ins in the window. Off policies are listed, but have no sign-in data.'

    # Facts: scope and window
    $policiesIn = @(Get-CAInvReportValue $Model 'Policies' @() | Where-Object { $null -ne $_ })
    $facts = [System.Text.StringBuilder]::new()
    [void]$facts.Append('<div class="facts">')
    $total = Get-CAInvReportValue $scope 'Total' $policiesIn.Count
    $stateText = '{0} On, {1} Report-only, {2} Off' -f (Get-CAInvReportValue $scope 'Enabled' 0), (Get-CAInvReportValue $scope 'ReportOnly' 0), (Get-CAInvReportValue $scope 'Disabled' 0)
    $scopeText = '<b>Policies in scope:</b> ' + (ConvertTo-CAInvHtmlText $total) + ' (' + (ConvertTo-CAInvHtmlText $stateText) + ')'
    $configured = Get-CAInvReportValue $scope 'Configured' $true
    if ($configured -eq $false) {
        $scopeText += ' &middot; All policies in the tenant (no <code>CAInventory.TargetPolicyInclude</code>/<code>Exclude</code> set)'
    }
    else {
        $include = @(Get-CAInvReportValue $scope 'Include' @() | Where-Object { $_ } | ForEach-Object { '<code>' + (ConvertTo-CAInvHtmlText $_) + '</code>' })
        $exclude = @(Get-CAInvReportValue $scope 'Exclude' @() | Where-Object { $_ } | ForEach-Object { '<code>' + (ConvertTo-CAInvHtmlText $_) + '</code>' })
        $scopeText += ' &middot; Include ' + $(if ($include.Count) { $include -join ', ' } else { 'all policies' })
        if ($exclude.Count) {
            $scopeText += ' &middot; Exclude ' + ($exclude -join ', ')
            $excludedCount = Get-CAInvReportValue $scope 'ExcludedCount'
            if ($null -ne $excludedCount) { $scopeText += ' (' + (ConvertTo-CAInvHtmlText $excludedCount) + ' policies left out)' }
        }
    }
    [void]$facts.Append('<div>' + $scopeText + '</div>')

    if ($window) {
        $days = Get-CAInvReportValue $window 'RequestedDays'
        $from = Format-CAInvReportDay (Get-CAInvReportValue $window 'From')
        $to = Format-CAInvReportDay (Get-CAInvReportValue $window 'To')
        $wText = '<b>Window:</b> '
        if ($from -and $to) { $wText += (ConvertTo-CAInvHtmlText "$from to $to") + ' ' }
        if ($null -ne $days) { $wText += '(' + (ConvertTo-CAInvHtmlText $days) + ' days requested)' }
        $wText += ' &middot; <b>Report-only minimum:</b> ' + $minimumDays + ' days'
        $availRaw = Get-CAInvReportValue $window 'AvailableFrom'
        $fromRaw = Get-CAInvReportValue $window 'From'
        if ($availRaw -and $fromRaw -and (Get-CAInvReportDate $availRaw) -gt (Get-CAInvReportDate $fromRaw)) {
            $availDays = [int][math]::Floor(((Get-CAInvReportDate (Get-CAInvReportValue $window 'To' $now)) - (Get-CAInvReportDate $availRaw)).TotalDays)
            $wText += ' &middot; <b>The log only reached back to ' + (ConvertTo-CAInvHtmlText (Format-CAInvReportDay $availRaw)) + '</b> (' + $availDays + ' days of data)'
        }
        [void]$facts.Append('<div>' + $wText + '</div>')
        $interactiveText = (Format-CAInvReportNumber (Get-CAInvReportValue $window 'InteractiveRows' 0)) + ' interactive'
        $nonText = (Format-CAInvReportNumber (Get-CAInvReportValue $window 'NonInteractiveRows' 0)) + ' non-interactive'
        $nonSource = [string](Get-CAInvReportValue $window 'NonInteractiveSource' '')
        $fallbackLine = $null
        $gapLine = $null
        $lawLine = $null
        if ($nonSource) {
            # The source per kind: Log Analytics is the base; the periods it misses and the last two hours come from Graph,
            # each moment from one source only.
            $rowsText = '<b>Sign-ins read:</b> ' + $interactiveText + ' (Graph <code>auditLogs/signIns</code>), ' + $nonText
            if ($nonSource -eq 'Log Analytics') {
                $detail = 'Log Analytics'
                $workspace = [string](Get-CAInvReportValue $window 'NonInteractiveWorkspace' '')
                if ($workspace) { $detail += ' workspace ' + (ConvertTo-CAInvHtmlText $workspace) }
                $grouped = Get-CAInvReportValue $window 'NonInteractiveGroupedRows'
                if ($null -ne $grouped) { $detail += ', ' + (Format-CAInvReportNumber $grouped) + ' grouped rows' }
                $latestRaw = Get-CAInvReportValue $window 'NonInteractiveLatest'
                # The newest record is the real end of this part of the window; ingestion runs behind the read.
                if ($latestRaw) { $detail += ', newest ' + (ConvertTo-CAInvHtmlText ((Get-CAInvReportDate $latestRaw).ToString('d MMM yyyy HH:mm', $inv))) + ' UTC' }
                # The last two hours (and the periods in the line below) come from Graph, from this time on.
                $tailRaw = Get-CAInvReportValue $window 'NonInteractiveGraphTailFrom'
                if ($tailRaw) { $detail += ', from ' + (ConvertTo-CAInvHtmlText ((Get-CAInvReportDate $tailRaw).ToString('d MMM yyyy HH:mm', $inv))) + ' UTC on read from Graph' }
                $rowsText += ' (' + $detail + ')'
                $gapLine = Get-CAInvPolicyImpactGapLine -Window $window
                if (-not $readError) {
                    $lawLine = '<div>Log Analytics does not guarantee that every record arrives, so a few sign-ins can be missing. Set <code>CAInventory.ImpactGraphOnly</code> to true to read everything from Graph.</div>'
                }
            }
            else {
                $rowsText += ' (Graph)'
                $reason = [string](Get-CAInvReportValue $window 'NonInteractiveFallbackReason' '')
                if ($reason) {
                    if ([string](Get-CAInvReportValue $window 'NonInteractiveFallbackKind' '') -eq 'Failed') {
                        $fallbackLine = '<div><b>Log Analytics failed, so the non-interactive sign-ins were read from Graph:</b> ' + (ConvertTo-CAInvHtmlText $reason) + '</div>'
                    }
                    else { $fallbackLine = '<div>Log Analytics not used: ' + (ConvertTo-CAInvHtmlText $reason) + '.</div>' }
                }
            }
        }
        else {
            $source = [string](Get-CAInvReportValue $window 'Source' '')
            $sourceText = switch ($source) {
                'Graph' { 'Graph <code>auditLogs/signIns</code>' }
                'LogAnalytics' { 'Log Analytics <code>SigninLogs</code>, <code>AADNonInteractiveUserSignInLogs</code>' }
                default { if ($source) { ConvertTo-CAInvHtmlText $source } else { 'unknown' } }
            }
            $rowsText = '<b>Sign-ins read:</b> ' + $interactiveText + ', ' + $nonText + ' &middot; source ' + $sourceText
        }
        $secs = Get-CAInvReportValue $window 'ReadSeconds'
        if ($null -ne $secs) { $rowsText += ' &middot; <b>Read time:</b> ' + (Format-CAInvDuration ([double]$secs)) }
        [void]$facts.Append('<div>' + $rowsText + '</div>')
        if ($fallbackLine) { [void]$facts.Append($fallbackLine) }
        if ($gapLine) { [void]$facts.Append($gapLine) }
        if ($lawLine) { [void]$facts.Append($lawLine) }
    }
    [void]$facts.Append('</div>')

    # Callouts
    $banners = [System.Text.StringBuilder]::new()
    if ($readError) {
        [void]$banners.AppendLine('<div class="callout fail" role="alert"><b>The sign-in logs could not be read:</b> ' + (ConvertTo-CAInvHtmlText $readError) + '<br>Impact is not measured. The policies are listed, but no result on this page means a policy has no impact.</div>')
    }
    $unmatched = @(Get-CAInvReportValue $scope 'Unmatched' @() | Where-Object { $_ })
    foreach ($note in @(Get-CAInvReportValue $Model 'Notes' @() | Where-Object { $_ })) {
        [void]$banners.AppendLine('<div class="callout">' + (ConvertTo-CAInvHtmlText $note) + '</div>')
    }
    if ($unmatched.Count) {
        $list = ($unmatched | ForEach-Object { '<code>' + (ConvertTo-CAInvHtmlText $_) + '</code>' }) -join ', '
        [void]$banners.AppendLine('<div class="callout fail" role="alert"><b>' + $unmatched.Count + ' include or exclude ' + $(if ($unmatched.Count -eq 1) { 'entry' } else { 'entries' }) + ' matched no policy:</b> ' + $list + '. Check the spelling in CAInventory.TargetPolicyInclude and CAInventory.TargetPolicyExclude.</div>')
    }

    # Policy rows
    $rows = foreach ($p in $policiesIn) {
        $state = [string](Get-CAInvReportValue $p 'State' '')
        $status = [string](Get-CAInvReportValue $p 'Status' 'unknown')
        if ($readError) { $status = 'error' }
        $info = if ($status -eq 'error') { @{ Label = 'Not measured'; Class = 's-skip out'; Group = 'error'; Rank = 0 } } else { Get-CAInvPolicyImpactStatus -Status $status -State $state -ReportOnlyDays (Get-CAInvReportValue $p 'ReportOnlyDays') -MinimumDays $minimumDays }
        [pscustomobject]@{ Policy = $p; State = $state; Status = $status; Info = $info
            Blocked = $(if ($readError) { 0 } else { [long](Get-CAInvReportValue $p 'Blocked' 0) }); Prompted = $(if ($readError) { 0 } else { [long](Get-CAInvReportValue $p 'Prompted' 0) })
            Name = [string](Get-CAInvReportValue $p 'Name' '') }
    }
    $rows = @($rows | Sort-Object @{ Expression = { $_.Info.Rank } }, @{ Expression = { $_.Blocked }; Descending = $true }, @{ Expression = { $_.Prompted }; Descending = $true }, @{ Expression = { $_.Name } })

    $warnText = @{
        certificatePrompt = 'Report-only with compliant device: users on macOS, iOS and Android can get a certificate prompt. Microsoft advises excluding those platforms while in report-only.'
        appProtectionReportOnly = 'Report-only does not run Require app protection policy: Entra logs Report-only: Failure while the app may pass once the policy is On (Microsoft Learn). The users below used apps in scope; check that the apps support app protection and that an app protection policy is assigned to them (Device-11).'
    }
    $stateLabel = @{ enabled = 'On'; enabledForReportingButNotEnforced = 'Report-only'; disabled = 'Off' }
    $dataPolicies = [System.Collections.Generic.List[object]]::new()
    $counts = @{ block = 0; prompt = 0; unknown = 0; none = 0; nodata = 0 }
    $blockedUsers = @{}; $promptedUsers = @{}
    $tb = [System.Text.StringBuilder]::new()
    $i = 0
    foreach ($row in $rows) {
        $p = $row.Policy
        $state = $row.State
        $on = $state -eq 'enabled'
        $dash = $row.Status -in @('off', 'notest', 'appprotection', 'workload', 'error')
        if ($counts.ContainsKey($row.Info.Group)) { $counts[$row.Info.Group]++ }
        $users = @()
        if (-not $readError) {
            $users = @(foreach ($u in @(Get-CAInvReportValue $p 'Users' @())) {
                    if ($null -eq $u) { continue }
                    $result = [string](Get-CAInvReportValue $u 'Result' 'unknown')
                    if ($result -notin @('block', 'prompt', 'unknown')) { $result = 'unknown' }
                    $upn = [string](Get-CAInvReportValue $u 'UserPrincipalName' '')
                    $uid = [string](Get-CAInvReportValue $u 'UserId' '')
                    $key = if ($uid) { $uid.ToLowerInvariant() } else { $upn.ToLowerInvariant() }
                    if ($result -eq 'block') { $blockedUsers[$key] = $true } elseif ($result -eq 'prompt') { $promptedUsers[$key] = $true }
                    $last = Get-CAInvReportValue $u 'LastSeen'
                    , @(
                        $upn, $uid, $result,
                        [long](Get-CAInvReportValue $u 'Interactive' 0), [long](Get-CAInvReportValue $u 'NonInteractive' 0),
                        [string](Get-CAInvReportValue $u 'TopApp' ''), [string](Get-CAInvReportValue $u 'Client' ''),
                        $(if ($last) { (Get-CAInvReportDate $last).ToString('yyyy-MM-dd HH:mm', $inv) } else { '' }),
                        [string](Get-CAInvReportValue $u 'Reason' '')
                    )
                })
        }
        $dataPolicies.Add([ordered]@{ name = $row.Name; on = $on; users = $users })

        $rate = Get-CAInvReportValue $p 'BlockRatePercent'
        $over = (-not $dash) -and $null -ne $rate -and [double]$rate -ge $threshold
        $trClass = 'prow' + $(if ($users.Count) { '' } else { ' flat' }) + $(if ($over) { ' over' } else { '' })

        $nameHtml = ConvertTo-CAInvHtmlText $row.Name
        $caret = if ($users.Count) { '<button type="button" class="exp" aria-expanded="false" aria-label="Show users for ' + $nameHtml + '">&#8250;</button>' } else { '<span class="nocaret"></span>' }
        $polCell = '<div class="pname">' + $caret + '<span>' + $nameHtml + '</span></div>'
        foreach ($w in @(Get-CAInvReportValue $p 'Warnings' @() | Where-Object { $_ })) {
            $text = if ($warnText.ContainsKey([string]$w)) { $warnText[[string]$w] } else { [string]$w }
            $polCell += '<div class="warn">' + (ConvertTo-CAInvHtmlText $text) + '</div>'
        }

        $stLabel = if ($stateLabel.ContainsKey($state)) { $stateLabel[$state] } else { $state }
        $stateCell = '<span class="chip' + $(if ($on) { ' pr' } else { '' }) + '">' + (ConvertTo-CAInvHtmlText $stLabel) + '</span>'

        $sinceRaw = Get-CAInvReportValue $p 'StateSince'
        if ($sinceRaw) {
            $since = Get-CAInvReportDate $sinceRaw
            $sinceDays = [int][math]::Floor(($now - $since).TotalDays)
            $sinceCell = '<td class="num nowrap' + $(if ($sinceDays -lt 7 -or $row.Status -eq 'reportonlyshort') { ' unk' } else { '' }) + '">' + (ConvertTo-CAInvHtmlText $since.ToString('d MMM yyyy', $inv)) + '<span class="rate">' + $sinceDays + ' days</span></td>'
        }
        else {
            $sinceCell = '<td class="num unk">Unknown</td>'
        }

        if ($dash) {
            $blockCell = '<td class="num unk">&mdash;</td>'
            $promptCell = '<td class="num unk">&mdash;</td>'
            $evalCell = '<td class="num unk">&mdash;</td>'
        }
        else {
            $rateHtml = ''
            if ($null -ne $rate) {
                $r = [double]$rate
                $rt = if ($r -gt 0 -and $r -lt 0.1) { '&lt;0.1' } else { $r.ToString('0.#', $inv) }
                $rateHtml = '<span class="rate' + $(if ($over) { ' over' } else { '' }) + '" title="Share of evaluated sign-ins">' + $rt + '% of sign-ins</span>'
            }
            $blockCell = '<td class="num' + $(if ($row.Blocked -gt 0 -or $over) { ' bad' } else { '' }) + '">' + (Format-CAInvReportNumber $row.Blocked) + $rateHtml + '</td>'
            $promptCell = if ($on) { '<td class="num unk" title="A passed prompt on an On policy is logged as success.">&mdash;</td>' } else { '<td class="num">' + (Format-CAInvReportNumber $row.Prompted) + '</td>' }
            $evalCell = '<td class="num">' + (Format-CAInvReportNumber (Get-CAInvReportValue $p 'SignInsEvaluated' 0)) + '</td>'
        }
        $statusCell = '<td class="c-st"><span class="pill ' + $row.Info.Class + '">' + (ConvertTo-CAInvHtmlText $row.Info.Label) + '</span></td>'

        [void]$tb.AppendLine('<tr class="' + $trClass + '" data-i="' + $i + '" data-group="' + $row.Info.Group + '"><td>' + $polCell + '</td><td>' + $stateCell + '</td><td class="small">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $p 'Targets' '')) + '</td><td class="small">' + (ConvertTo-CAInvHtmlText (Get-CAInvReportValue $p 'Requires' '')) + '</td>' + $sinceCell + $blockCell + $promptCell + $evalCell + $statusCell + '</tr>')
        $i++
    }

    # Counts strip
    $tiles = if ($readError) {
        @(@($rows.Count, 'policies in target set', $false), @((Get-CAInvReportValue $scope 'Enabled' 0), 'On', $false), @((Get-CAInvReportValue $scope 'ReportOnly' 0), 'Report-only', $false), @((Get-CAInvReportValue $scope 'Disabled' 0), 'Off', $false))
    }
    else {
        @(
            @($rows.Count, 'policies in target set', $false), @($counts.block, 'block or would block someone', $true),
            @($counts.prompt, 'would only prompt', $false), @($counts.unknown, 'unknown result', $false),
            @($counts.none, 'no impact seen', $false), @($counts.nodata, 'too little data, untestable or Off', $false),
            @($blockedUsers.Count, 'users (would be) blocked', $true), @($promptedUsers.Count, 'users who would be prompted', $false)
        )
    }
    $sbc = [System.Text.StringBuilder]::new()
    [void]$sbc.Append('<div class="counts" aria-label="Counts">')
    foreach ($t in $tiles) {
        $cls = if ($t[2] -and [long]$t[0] -gt 0) { 'n bad' } else { 'n' }
        [void]$sbc.Append('<div><div class="' + $cls + '">' + (Format-CAInvReportNumber $t[0]) + '</div><div class="l">' + (ConvertTo-CAInvHtmlText $t[1]) + '</div></div>')
    }
    if ($readError) { [void]$sbc.Append('<div><div class="n bad">Failed</div><div class="l">sign-in read</div></div>') }
    [void]$sbc.Append('</div>')

    if ($rows.Count -eq 0) {
        [void]$sbc.Clear()
        $main = '<div class="callout"><b>No policies in scope.</b> ' + $(if ($configured -eq $false) { 'The tenant has no Conditional Access policies.' } else { 'No policy matched CAInventory.TargetPolicyInclude and CAInventory.TargetPolicyExclude.' }) + '</div>'
    }
    else {
        $legend = [System.Text.StringBuilder]::new()
        [void]$legend.Append('<div class="legend" id="filters"><span class="fgroup">')
        if (-not $readError) {
            [void]$legend.Append('<span class="flabel">Show</span>')
            foreach ($f in @(@('block', 's-fail', 'Blocks / would block'), @('prompt', 's-inv', 'Would prompt'), @('unknown', 's-inv out', 'Unknown result'), @('none', 's-pass', 'No impact seen'), @('nodata', 's-skip out', 'No data or too little'))) {
                [void]$legend.Append('<button type="button" class="pill fbtn ' + $f[1] + '" data-filter="' + $f[0] + '" aria-pressed="false">' + $f[2] + '<span class="fc">' + $counts[$f[0]] + '</span></button>')
            }
            [void]$legend.Append('<button type="button" class="btn freset" id="freset" hidden>Show all</button>')
        }
        [void]$legend.Append('</span><span class="viewbar" role="group" aria-label="View"><span class="flabel">View</span><button type="button" class="btn" id="v-pol" aria-pressed="true">Per policy</button><button type="button" class="btn" id="v-usr" aria-pressed="false">Per user</button></span></div>')

        $explain = '<div class="callout" style="max-width:none"><b>Blocked</b> (policy On) = <code>failure</code>: this really happened to the user. <b>Would block</b> (Report-only) = <code>reportOnlyFailure</code>: the user could not have met the policy (no compliant device, blocked location, legacy client). <b>Would prompt</b> = <code>reportOnlyInterrupted</code>: the user would get an extra step (MFA, terms of use). Report-only does not show whether the user passes that step (Microsoft Learn). A report-only token protection failure with status code 1004, or 1003 on macOS or iOS, also counts as a prompt (only for sign-ins read from Log Analytics; Graph does not return the code): the user upgrades the device registration once at the next sign-in (Microsoft Learn). A policy that is On has no prompt result: a passed prompt is logged as <code>success</code>. <b>Unknown result</b>: Entra could not decide, mostly <code>notEnoughInformationReporting</code> (it lacked the device or other information to evaluate the policy, often with error 50097), or the log returned a result this pack does not know. It proves neither impact nor no impact; check the sign-ins in Entra. <b>App protection: not testable in report-only</b>: report-only does not run <i>Require app protection policy</i>, so Entra logs <code>reportOnlyFailure</code> even for apps that would pass once the policy is On (Microsoft Learn). The users and apps in scope are listed as unknown, not as a block. <b>Too short to judge</b>: a report-only policy without impact seen that has been in report-only for less than ' + $minimumDays + ' days (<code>CAInventory.ReportOnlyMinimumDays</code>), or since a date that could not be determined. No impact seen in that time does not make it ready to switch on. A red edge marks a block rate at or above ' + $thresholdText + '% of evaluated sign-ins. Click a policy for its users.</div>'

        $polView = '<section id="polview"><div class="tablewrap"><table id="pol" class="impact"><thead><tr><th class="c-pol">Policy</th><th>State</th><th>Targets</th><th>Requires</th><th class="num">In this state since</th><th class="num">(Would) block</th><th class="num">Would prompt</th><th class="num">Sign-ins evaluated</th><th>Status</th></tr></thead><tbody>' + "`n" + $tb.ToString() + '</tbody></table></div><p class="none" id="polnone" hidden>No policies with the selected status.</p></section>'

        $noUsers = if ($readError) { 'No user data: the sign-in read failed.' } else { 'No user was blocked, prompted or had an unknown result in the window.' }
        $usrView = '<section id="usrview" hidden><div class="bar"><input id="q" class="field grow" type="search" placeholder="Search user or policy" aria-label="Search user or policy"><button id="csvu" type="button" class="btn">Download CSV</button><span class="info" id="uinfo"></span></div><div class="tablewrap"><table id="usr" class="impact"><thead><tr><th>User</th><th class="num">Policies that (would) block</th><th class="num">Policies that would prompt</th><th>Policies</th><th>Last affected sign-in (UTC)</th></tr></thead><tbody></tbody></table></div><p class="none" id="usrnone" hidden>' + $noUsers + '</p><div class="pager"><button id="uprev" type="button" class="btn">Previous</button><span id="upageinfo"></span><button id="unext" type="button" class="btn">Next</button></div></section>'

        if ($readError) { $explain = '' }
        $main = $legend.ToString() + "`n" + $explain + "`n" + $polView + "`n" + $usrView
    }

    $footer = '<p class="foot" style="margin-top:18px"><b>Not proven:</b> the log only shows users who signed in during the window; someone on leave is missing. Results logged before a switch between On and Report-only are left out, so the page measures the policy in its current state; other edits during the window can still show in older rows. Failures logged while a sign-in waited for MFA or MFA registration are left out, because the completed sign-in is logged again. Service principals and agents are not in these logs. A blocked user on an On policy may have succeeded later on another device; the count is users with at least one failure. Policies on user actions (such as Register security information) are not evaluated in report-only.</p>' +
    '<p class="foot" style="margin-top:8px">This page lists user names with the policies that block or would prompt them; treat the Maester report as confidential. Turn the pages off with CAInventory.AttachReport = false.</p>'

    $body = $header.Replace('</header>', $facts.ToString() + "`n</header>") + "`n" + $banners.ToString() + $sbc.ToString() + "`n" + $main + "`n" + $footer
    $data = [ordered]@{ policies = @($dataPolicies) }
    New-CAInvReportPage -Title 'Policy impact' -Body $body -DataJson (ConvertTo-CAInvScriptJson $data) -Script (Get-CAInvPolicyImpactScript)
}
