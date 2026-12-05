(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function escapeCsvCell(val) {
    var s = String(val == null ? '' : val);
    // Prevent CSV formula injection (=, +, -, @, tab, CR)
    if (/^[=+\-@\t\r]/.test(s)) {
      s = "'" + s;
    }
    if (/[",\n\r]/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  /**
   * Deep-clone AnalysisResult and optionally redact recipient addresses (FR-10.5).
   */
  function prepareResultForExport(result, redactRecipients) {
    var clone = JSON.parse(JSON.stringify(result));
    if (!redactRecipients) return clone;

    var recipientEmails = [];
    function collectEmails(str) {
      if (!str) return;
      var re = /[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}/g;
      var m;
      while ((m = re.exec(str)) !== null) {
        var em = m[0].toLowerCase();
        if (recipientEmails.indexOf(em) === -1) recipientEmails.push(em);
      }
    }

    collectEmails(clone.summary.to);
    collectEmails(clone.summary.cc);
    for (var h = 0; h < clone.headers.length; h++) {
      var ln = clone.headers[h].name.toLowerCase();
      if (ln === 'to' || ln === 'cc' || ln === 'delivered-to' || ln === 'x-original-to') {
        collectEmails(clone.headers[h].decodedValue || clone.headers[h].rawValue);
      }
    }

    function redactText(text) {
      if (!text || typeof text !== 'string') return text;
      var out = text;
      for (var i = 0; i < recipientEmails.length; i++) {
        var escaped = recipientEmails[i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        out = out.replace(new RegExp(escaped, 'gi'), '[REDACTED_RECIPIENT]');
      }
      return out;
    }

    clone.summary.to = clone.summary.to ? '[REDACTED_RECIPIENT]' : '';
    clone.summary.cc = clone.summary.cc ? '[REDACTED_RECIPIENT]' : '';

    for (var i = 0; i < clone.headers.length; i++) {
      var hname = clone.headers[i].name.toLowerCase();
      if (hname === 'to' || hname === 'cc' || hname === 'delivered-to' || hname === 'x-original-to') {
        clone.headers[i].rawValue = '[REDACTED_RECIPIENT]';
        clone.headers[i].decodedValue = '[REDACTED_RECIPIENT]';
      } else {
        clone.headers[i].rawValue = redactText(clone.headers[i].rawValue);
        clone.headers[i].decodedValue = redactText(clone.headers[i].decodedValue);
      }
    }

    if (clone.bodyView && clone.bodyView.textPreview) {
      clone.bodyView.textPreview = redactText(clone.bodyView.textPreview);
    }

    return clone;
  }

  /**
   * Build canonical JSON export conforming to SRS Section 4.1 (FR-10.1).
   */
  function exportJson(result, redactRecipients) {
    var data = prepareResultForExport(result, redactRecipients);
    var canonical = {
      meta: data.meta,
      summary: {
        from: data.summary.from,
        to: data.summary.to,
        cc: data.summary.cc,
        subject: data.summary.subject,
        date: data.summary.date,
        messageId: data.summary.messageId,
        replyTo: data.summary.replyTo,
        returnPath: data.summary.returnPath
      },
      headers: data.headers,
      hops: data.hops,
      auth: {
        spf: data.auth.spf,
        dkim: data.auth.dkim,
        dmarc: data.auth.dmarc,
        arc: data.auth.arc,
        alignment: data.auth.alignment
      },
      identity: data.identity,
      urls: data.urls.map(function (u) {
        return {
          original: u.original,
          defanged: u.defanged,
          host: u.host,
          flags: u.flags
        };
      }),
      attachments: data.attachments,
      bodyFlags: data.bodyFlags,
      findings: data.findings.map(function (f) {
        return {
          ruleId: f.ruleId,
          severity: f.severity,
          title: f.title,
          explanation: f.explanation,
          action: f.action,
          weight: f.weight
        };
      }),
      score: {
        value: data.score.value,
        verdict: data.score.verdict
      }
    };
    return JSON.stringify(canonical, null, 2);
  }

  /**
   * Extract deduplicated IOCs (defanged domains, IPs, defanged URLs, SHA-256 hashes) (FR-10.3).
   */
  function collectIocs(result, redactRecipients) {
    var data = prepareResultForExport(result, redactRecipients);
    var RE = NS.RuleEngine;
    var rows = [];
    var seen = {};

    function add(type, value, context) {
      if (!value) return;
      var key = type + '::' + value;
      if (seen[key]) return;
      seen[key] = true;
      rows.push({ type: type, value: value, context: context || '' });
    }

    var fromAddrs = NS.HeaderParser.parseAddressList(data.summary.from);
    if (fromAddrs[0] && fromAddrs[0].domain) {
      add('domain', RE.defangHost(fromAddrs[0].domain), 'From header');
    }
    var replyAddrs = NS.HeaderParser.parseAddressList(data.summary.replyTo);
    if (replyAddrs[0] && replyAddrs[0].domain) {
      add('domain', RE.defangHost(replyAddrs[0].domain), 'Reply-To header');
    }
    var rpAddrs = NS.HeaderParser.parseAddressList(data.summary.returnPath);
    if (rpAddrs[0] && rpAddrs[0].domain) {
      add('domain', RE.defangHost(rpAddrs[0].domain), 'Return-Path header');
    }

    for (var h = 0; h < data.hops.length; h++) {
      if (data.hops[h].ip) {
        add('ip', RE.defangHost(data.hops[h].ip), 'Hop ' + data.hops[h].index + ' (' + data.hops[h].ipType + ')');
      }
    }

    for (var u = 0; u < data.urls.length; u++) {
      var uObj = data.urls[u];
      if (uObj.host) add('domain', RE.defangHost(uObj.host), 'URL host');
      add('url', uObj.defanged, uObj.flags.join(', ') || uObj.source);
    }

    for (var a = 0; a < data.attachments.length; a++) {
      var att = data.attachments[a];
      add('sha256', att.sha256, att.filename + ' (' + att.type + ')');
    }

    return rows;
  }

  function exportIocsCsv(result, redactRecipients) {
    var rows = collectIocs(result, redactRecipients);
    var lines = ['type,value,context'];
    for (var i = 0; i < rows.length; i++) {
      lines.push([
        escapeCsvCell(rows[i].type),
        escapeCsvCell(rows[i].value),
        escapeCsvCell(rows[i].context)
      ].join(','));
    }
    return lines.join('\n');
  }

  function exportIocsText(result, redactRecipients) {
    var rows = collectIocs(result, redactRecipients);
    if (rows.length === 0) return 'No IOCs extracted.';
    return rows.map(function (r) {
      return '[' + r.type.toUpperCase() + '] ' + r.value + (r.context ? '  (' + r.context + ')' : '');
    }).join('\n');
  }

  /**
   * Build short summary text suitable for a ticket or security team message (FR-10.4).
   */
  function buildTicketSummary(result, redactRecipients) {
    var data = prepareResultForExport(result, redactRecipients);
    var topFindings = data.findings.filter(function (f) { return f.weight > 0; }).slice(0, 5);
    var lines = [
      '=== Phishing Email & Header Analysis Summary ===',
      'Verdict: ' + data.score.verdict.toUpperCase() + ' (' + data.score.value + '/100) [Advisory only]',
      'Analysed: ' + data.meta.analysedAt + ' | Mode: ' + data.meta.inputType,
      'Subject: ' + (data.summary.subject || '(none)'),
      'From: ' + (data.summary.from || '(none)'),
      'To: ' + (data.summary.to || '(none)'),
      'Reply-To: ' + (data.summary.replyTo || '(none)'),
      'Auth: SPF=' + data.auth.spf + ' (align:' + data.auth.alignment.spf + '), DKIM=' + data.auth.dkim + ' (align:' + data.auth.alignment.dkim + '), DMARC=' + data.auth.dmarc,
      '',
      'Top Findings:'
    ];

    if (topFindings.length === 0) {
      lines.push('- No weighted risk indicators triggered.');
    } else {
      for (var i = 0; i < topFindings.length; i++) {
        lines.push('- [' + topFindings[i].severity + ' +' + topFindings[i].weight + '] ' + topFindings[i].title);
      }
    }

    var defangedUrls = data.urls.slice(0, 5).map(function (u) { return u.defanged; });
    if (defangedUrls.length > 0) {
      lines.push('');
      lines.push('Defanged URLs (first ' + defangedUrls.length + '):');
      for (var u = 0; u < defangedUrls.length; u++) {
        lines.push('- ' + defangedUrls[u]);
      }
    }

    if (data.attachments.length > 0) {
      lines.push('');
      lines.push('Attachments:');
      for (var a = 0; a < data.attachments.length; a++) {
        var att = data.attachments[a];
        lines.push('- ' + att.filename + ' (' + att.type + ', ' + att.size + ' B, SHA-256: ' + att.sha256 + ')');
      }
    }

    lines.push('');
    lines.push('Note: Client-side advisory analysis only; not a guarantee of safety or malice.');
    return lines.join('\n');
  }

  /**
   * Generate a standalone, inert, printable HTML report (FR-10.2, NFR-S3).
   */
  function exportPrintableHtml(result, redactRecipients) {
    var data = prepareResultForExport(result, redactRecipients);
    var rows = data.findings.map(function (f) {
      return '<tr><td>' + escapeHtml(f.ruleId) + '</td><td>' + escapeHtml(f.severity) + '</td><td>' +
        escapeHtml(f.title) + '<br><small>' + escapeHtml(f.explanation) + '</small></td><td>+' +
        escapeHtml(f.weight) + '</td></tr>';
    }).join('');

    var urlRows = data.urls.map(function (u) {
      return '<tr><td><code>' + escapeHtml(u.defanged) + '</code></td><td>' +
        escapeHtml(u.flags.join(', ') || 'none') + '</td></tr>';
    }).join('');

    var attRows = data.attachments.map(function (a) {
      return '<tr><td>' + escapeHtml(a.filename) + '</td><td>' + escapeHtml(a.type) +
        '</td><td>' + escapeHtml(a.size) + ' B</td><td><code>' + escapeHtml(a.sha256) + '</code></td></tr>';
    }).join('');

    return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' +
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\';">' +
      '<title>Phishing Analysis Report - ' + escapeHtml(data.score.verdict) + '</title>' +
      '<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#111827;line-height:1.5}' +
      'h1,h2{margin-top:24px}table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}' +
      'th,td{border:1px solid #d1d5db;padding:8px;text-align:left;vertical-align:top;word-break:break-word}' +
      'th{background:#f3f4f6}.box{border:1px solid #d1d5db;border-radius:8px;padding:14px;background:#f9fafb}' +
      'code{font-family:ui-monospace,monospace;font-size:12px}</style></head><body>' +
      '<h1>Phishing Email &amp; Header Analysis Report</h1>' +
      '<div class="box"><strong>Verdict:</strong> ' + escapeHtml(data.score.verdict) + ' (' + escapeHtml(data.score.value) + '/100)<br>' +
      '<strong>Guidance:</strong> ' + escapeHtml(data.score.guidance) + '<br>' +
      '<strong>Disclaimer:</strong> This verdict is advisory only and is not a guarantee of safety or malice. Generated locally in the browser.<br>' +
      '<strong>Analysed At:</strong> ' + escapeHtml(data.meta.analysedAt) + ' (' + escapeHtml(data.meta.inputType) + ')</div>' +
      '<h2>Message Summary</h2><table>' +
      '<tr><th>From</th><td>' + escapeHtml(data.summary.from || '(none)') + '</td></tr>' +
      '<tr><th>To</th><td>' + escapeHtml(data.summary.to || '(none)') + '</td></tr>' +
      '<tr><th>Subject</th><td>' + escapeHtml(data.summary.subject || '(none)') + '</td></tr>' +
      '<tr><th>Date</th><td>' + escapeHtml(data.summary.date || '(none)') + '</td></tr>' +
      '<tr><th>Reply-To</th><td>' + escapeHtml(data.summary.replyTo || '(none)') + '</td></tr>' +
      '<tr><th>Return-Path</th><td>' + escapeHtml(data.summary.returnPath || '(none)') + '</td></tr>' +
      '<tr><th>Authentication</th><td>SPF: ' + escapeHtml(data.auth.spf) + ' (' + escapeHtml(data.auth.alignment.spf) + '), DKIM: ' +
      escapeHtml(data.auth.dkim) + ' (' + escapeHtml(data.auth.alignment.dkim) + '), DMARC: ' + escapeHtml(data.auth.dmarc) + '</td></tr>' +
      '</table>' +
      '<h2>Findings (' + data.findings.length + ')</h2>' +
      (rows ? '<table><thead><tr><th>Rule</th><th>Severity</th><th>Finding</th><th>Weight</th></tr></thead><tbody>' + rows + '</tbody></table>' : '<p>No findings.</p>') +
      '<h2>Defanged URLs (' + data.urls.length + ')</h2>' +
      (urlRows ? '<table><thead><tr><th>Defanged URL</th><th>Flags</th></tr></thead><tbody>' + urlRows + '</tbody></table>' : '<p>No URLs extracted.</p>') +
      '<h2>Attachments (' + data.attachments.length + ')</h2>' +
      (attRows ? '<table><thead><tr><th>Filename</th><th>Type</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>' + attRows + '</tbody></table>' : '<p>No attachments.</p>') +
      '</body></html>';
  }

  NS.Exporter = {
    prepareResultForExport: prepareResultForExport,
    exportJson: exportJson,
    collectIocs: collectIocs,
    exportIocsCsv: exportIocsCsv,
    exportIocsText: exportIocsText,
    buildTicketSummary: buildTicketSummary,
    exportPrintableHtml: exportPrintableHtml
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
