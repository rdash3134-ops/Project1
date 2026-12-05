(function (root) {
  'use strict';

  var PG = root.PhishGuard;
  var Tests = (root.PhishGuardTests = root.PhishGuardTests || []);

  function assert(cond, msg) {
    if (!cond) throw new Error(msg || 'Assertion failed');
  }

  function addSecTest(name, fn) {
    Tests.push({ suite: 'Security & Performance', name: name, fn: fn });
  }

  addSecTest('Security: XSS payloads in headers, filenames, URLs, and HTML never execute or become live HTML', async function () {
    root.__xssTriggered = false;
    var payloadEmail = [
      'From: "<img src=x onerror=window.__xssTriggered=true>" <attacker@evil.com>',
      'To: target@example.org',
      'Subject: <script>window.__xssTriggered=true</script>',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <xss@evil.com>',
      'Content-Type: multipart/mixed; boundary="XSSBOUND"',
      '',
      '--XSSBOUND',
      'Content-Type: text/html; charset="utf-8"',
      '',
      '<html><body><script>window.__xssTriggered=true</script><a href="javascript:window.__xssTriggered=true">http://trusted.com</a><img src=x onerror="window.__xssTriggered=true"></body></html>',
      '--XSSBOUND',
      'Content-Type: application/octet-stream',
      'Content-Disposition: attachment; filename="<svg onload=window.__xssTriggered=true>.exe"',
      '',
      'MZ',
      '--XSSBOUND--'
    ].join('\n');

    var res = await PG.Analyzer.analyzeEmail(payloadEmail, { forceMainThread: true, skipYield: true });
    assert(root.__xssTriggered === false, 'XSS payload must never execute during parsing/scoring');

    // Verify printable HTML report escapes all XSS vectors
    var reportHtml = PG.Exporter.exportPrintableHtml(res, false);
    assert(reportHtml.indexOf('<script>window.__xssTriggered') === -1, 'Report HTML must escape <script>');
    assert(reportHtml.indexOf('<img src=x') === -1, 'Report HTML must escape <img>');
    assert(reportHtml.indexOf('<svg onload') === -1, 'Report HTML must escape <svg>');
  });

  addSecTest('Security: ReDoS stress test completes rapidly on pathological inputs', async function () {
    var longSpaces = 'a' + ' '.repeat(35000) + '!';
    var longPct = 'https://example.com/' + '%20'.repeat(10000);
    var pathological = [
      'From: "' + longSpaces + '" <a@example.com>',
      'Subject: ' + '=?UTF-8?Q?' + 'A'.repeat(20000) + '?=',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <redos@example.com>',
      'Received: from ' + 'a.'.repeat(500) + 'com by mx.example.org; Sat, 05 Dec 2026 10:00:00 +0000',
      'Content-Type: text/plain',
      '',
      longPct
    ].join('\n');

    var t0 = performance.now();
    var res = await PG.Analyzer.analyzeEmail(pathological, { forceMainThread: true, skipYield: true });
    var elapsed = performance.now() - t0;
    assert(res && res.score, 'Should produce valid result');
    assert(elapsed < 1000, 'ReDoS stress test took too long: ' + elapsed.toFixed(1) + ' ms');
  });

  addSecTest('Security: Zero browser storage persistence (NFR-S1)', function () {
    if (typeof localStorage !== 'undefined') {
      assert(localStorage.length === 0, 'localStorage must remain empty');
    }
    if (typeof sessionStorage !== 'undefined') {
      assert(sessionStorage.length === 0, 'sessionStorage must remain empty');
    }
    if (typeof document !== 'undefined') {
      assert(document.cookie === '', 'cookies must remain empty');
    }
  });

  addSecTest('Performance: 500 KB email < 2000 ms (NFR-P1)', async function () {
    var bigBody = 'Hello team, please review our quarterly metrics.\n'.repeat(10000); // ~490 KB
    var email = [
      'Authentication-Results: mx.example.org; spf=pass; dkim=pass header.d=example.org; dmarc=pass',
      'From: ops@example.org',
      'To: staff@example.org',
      'Subject: Quarterly Metrics Report',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <500kb@example.org>',
      'Content-Type: text/plain',
      '',
      bigBody
    ].join('\n');

    var t0 = performance.now();
    var res = await PG.Analyzer.analyzeEmail(email, { forceMainThread: true });
    var elapsed = performance.now() - t0;
    assert(elapsed < 2000, '500 KB email exceeded 2000 ms: ' + elapsed.toFixed(1) + ' ms');
    assert(res.score.verdict === 'Low', 'Expected Low verdict on clean 500 KB email');
  });

  addSecTest('Performance: 10 MB email < 15000 ms (NFR-P2)', async function () {
    var chunk = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz\n'.repeat(1600); // ~100 KB
    var b64 = btoa(chunk.slice(0, 75000)).repeat(130); // ~10 MB attachment
    var email = [
      'From: sender@example.org',
      'To: user@example.org',
      'Subject: Large attachment test',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <10mb@example.org>',
      'Content-Type: multipart/mixed; boundary="BIGBOUND"',
      '',
      '--BIGBOUND',
      'Content-Type: text/plain',
      '',
      'Please see attached archive.',
      '--BIGBOUND',
      'Content-Type: application/zip',
      'Content-Disposition: attachment; filename="archive.zip"',
      'Content-Transfer-Encoding: base64',
      '',
      b64.slice(0, 9500000),
      '--BIGBOUND--'
    ].join('\n');

    var t0 = performance.now();
    var res = await PG.Analyzer.analyzeEmail(email, { forceMainThread: true });
    var elapsed = performance.now() - t0;
    assert(elapsed < 15000, '10 MB email exceeded 15000 ms: ' + elapsed.toFixed(1) + ' ms');
    assert(res.attachments.length === 1 && res.attachments[0].sha256.length === 64, 'Expected SHA-256 on 10 MB attachment');
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
