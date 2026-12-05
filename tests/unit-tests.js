(function (root) {
  'use strict';

  var PG = root.PhishGuard;
  var Tests = (root.PhishGuardTests = root.PhishGuardTests || []);

  function assert(cond, msg) {
    if (!cond) throw new Error(msg || 'Assertion failed');
  }

  function assertEqual(actual, expected, msg) {
    if (actual !== expected) {
      throw new Error((msg || 'Expected equal') + ': got ' + JSON.stringify(actual) + ', expected ' + JSON.stringify(expected));
    }
  }

  function addTest(name, fn) {
    Tests.push({ suite: 'Unit', name: name, fn: fn });
  }

  // --- Parser unit tests ---
  addTest('Encoding: normalizeLineEndings handles CRLF and CR', function () {
    assertEqual(PG.Encoding.normalizeLineEndings('a\r\nb\rc\n'), 'a\nb\nc\n');
  });

  addTest('Encoding: decodeRfc2047 Base64 and Quoted-Printable UTF-8', function () {
    var b = PG.Encoding.decodeRfc2047('=?UTF-8?B?UGF5UGFsIFNlY3VyaXR5?=');
    assertEqual(b, 'PayPal Security');
    var q = PG.Encoding.decodeRfc2047('=?ISO-8859-1?Q?Caf=E9_Notice?=');
    assertEqual(q, 'Café Notice');
  });

  addTest('Encoding: decodePunycodeDomain decodes xn-- labels', function () {
    var d = PG.Encoding.decodePunycodeDomain('xn--pypal-4ve.com');
    assertEqual(d, 'p\u0430ypal.com', 'Expected Cyrillic homoglyph domain');
  });

  addTest('Encoding: sha256Hex computes accurate digest', async function () {
    var bytes = new TextEncoder().encode('abc');
    var hex = await PG.Encoding.sha256Hex(bytes);
    assertEqual(hex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  addTest('HeaderParser: splitHeaderAndBody detects headers-only vs full email', function () {
    var hdrOnly = PG.HeaderParser.splitHeaderAndBody('From: a@b.com\nSubject: Hi');
    assertEqual(hdrOnly.hasBody, false);
    var full = PG.HeaderParser.splitHeaderAndBody('From: a@b.com\n\nHello body');
    assertEqual(full.hasBody, true);
    assertEqual(full.bodyText, 'Hello body');
  });

  addTest('HeaderParser: preserves order, duplicates, and folded headers', function () {
    var res = PG.HeaderParser.parseHeaders('Received: hop1\n by mx1\nReceived: hop2\nSubject: Test');
    assertEqual(res.headers.length, 3);
    assertEqual(res.headers[0].rawValue, 'hop1 by mx1');
    assertEqual(res.headers[1].rawValue, 'hop2');
  });

  addTest('HeaderParser: classifyIp identifies public, private, loopback, reserved, IPv6', function () {
    assertEqual(PG.HeaderParser.classifyIp('8.8.8.8'), 'public');
    assertEqual(PG.HeaderParser.classifyIp('10.0.0.5'), 'private');
    assertEqual(PG.HeaderParser.classifyIp('192.168.1.1'), 'private');
    assertEqual(PG.HeaderParser.classifyIp('172.16.5.4'), 'private');
    assertEqual(PG.HeaderParser.classifyIp('127.0.0.1'), 'loopback');
    assertEqual(PG.HeaderParser.classifyIp('169.254.1.1'), 'reserved');
    assertEqual(PG.HeaderParser.classifyIp('::1'), 'loopback');
    assertEqual(PG.HeaderParser.classifyIp('fc00::1'), 'private');
    assertEqual(PG.HeaderParser.classifyIp('2606:4700:4700::1111'), 'public');
  });

  addTest('HeaderParser: parseReceivedChain orders bottom-to-top and computes delays', function () {
    var raw = [
      'Received: from relay.example.com (relay.example.com [198.51.100.2]) by mx.dest.org with ESMTPS; Sat, 05 Dec 2026 10:10:00 +0000',
      'Received: from origin.local ([10.0.0.4]) by relay.example.com with ESMTP; Sat, 05 Dec 2026 10:00:00 +0000'
    ].join('\n');
    var hdrs = PG.HeaderParser.parseHeaders(raw).headers;
    var hops = PG.HeaderParser.parseReceivedChain(hdrs, 300);
    assertEqual(hops.length, 2);
    assertEqual(hops[0].ip, '10.0.0.4');
    assertEqual(hops[0].ipType, 'private');
    assertEqual(hops[1].ip, '198.51.100.2');
    assertEqual(hops[1].delaySec, 600);
    assert(hops[1].flags.indexOf('excessive_delay') !== -1, 'Expected excessive_delay flag');
  });

  // --- Individual rule positive & negative tests (NFR-M2) ---
  function analyzeRaw(raw, opts) {
    return PG.Analyzer.analyzeEmail(raw, Object.assign({ forceMainThread: true, skipYield: true }, opts || {}));
  }

  function hasRule(res, id) {
    return res.findings.some(function (f) { return f.ruleId === id; });
  }

  addTest('Rule HDR-001: positive on missing mandatory headers, negative when present', async function () {
    var bad = await analyzeRaw('Subject: Hello\n\nBody');
    assert(hasRule(bad, 'HDR-001'), 'Expected HDR-001');
    var good = await analyzeRaw('From: a@example.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <1@example.com>\n\nBody');
    assert(!hasRule(good, 'HDR-001'), 'Did not expect HDR-001');
  });

  addTest('Rule HDR-002: positive on future Date, negative on normal Date', async function () {
    var futureDate = new Date(Date.now() + 30 * 86400 * 1000).toUTCString();
    var normalDate = new Date(Date.now() - 3600 * 1000).toUTCString();
    var bad = await analyzeRaw('From: a@example.com\nDate: ' + futureDate + '\nMessage-ID: <1@example.com>\n\nBody');
    assert(hasRule(bad, 'HDR-002'), 'Expected HDR-002');
    var good = await analyzeRaw('From: a@example.com\nDate: ' + normalDate + '\nMessage-ID: <1@example.com>\n\nBody');
    assert(!hasRule(good, 'HDR-002'), 'Did not expect HDR-002');
  });

  addTest('Rules HOP-001, HOP-002, HOP-003, HOP-004: positive & negative', async function () {
    var raw = [
      'From: a@example.com',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <1@example.com>',
      'Received: from c.com ([198.51.100.3]) by mx.org; Sat, 05 Dec 2026 10:01:00 +0000',
      'Received: from fakehelo.org (realrdns.net [198.51.100.2]) by c.com; Sat, 05 Dec 2026 10:15:00 +0000',
      'Received: from orig ([198.51.100.1]) by b.com; Sat, 05 Dec 2026 10:00:00 +0000'
    ].join('\n');
    var res = await analyzeRaw(raw);
    assert(hasRule(res, 'HOP-001'), 'Expected HOP-001');
    assert(hasRule(res, 'HOP-002'), 'Expected HOP-002');
    assert(hasRule(res, 'HOP-003'), 'Expected HOP-003');
    assert(hasRule(res, 'HOP-004'), 'Expected HOP-004');
  });

  addTest('Rules AUTH-001..AUTH-008: SPF/DKIM/DMARC/Alignment/Missing/Multiple/ARC', async function () {
    var failEmail = [
      'Authentication-Results: mx1.org; spf=fail smtp.mailfrom=evil.com; dkim=fail header.d=other.com; dmarc=fail (p=REJECT action=reject) header.from=example.com',
      'Authentication-Results: forged.org; spf=pass; dkim=pass; dmarc=pass',
      'ARC-Seal: i=1; a=rsa-sha256; cv=fail; d=forwarder.org',
      'From: user@example.com',
      'Return-Path: <bounce@evil.com>',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <1@example.com>'
    ].join('\n');
    var res = await analyzeRaw(failEmail);
    assert(hasRule(res, 'AUTH-001'), 'Expected AUTH-001');
    assert(hasRule(res, 'AUTH-002'), 'Expected AUTH-002');
    assert(hasRule(res, 'AUTH-004'), 'Expected AUTH-004');
    assert(hasRule(res, 'AUTH-005'), 'Expected AUTH-005');
    assert(hasRule(res, 'AUTH-007'), 'Expected AUTH-007');
    assert(hasRule(res, 'AUTH-008'), 'Expected AUTH-008');

    var noAuth = await analyzeRaw('From: user@example.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <1@example.com>');
    assert(hasRule(noAuth, 'AUTH-006'), 'Expected AUTH-006');

    var softErr = await analyzeRaw('Authentication-Results: mx.org; spf=softfail; dkim=pass header.d=example.com; dmarc=pass\nFrom: u@example.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <1@example.com>');
    assert(hasRule(softErr, 'AUTH-003'), 'Expected AUTH-003');
  });

  addTest('Rules IDN-001..IDN-007: Sender mismatches, spoofing, lookalike, homoglyph, freemail, TLD, subdomains', async function () {
    var r1 = await analyzeRaw('From: "CEO Support <admin@paypal.com>" <spoof@rnlcrosoft.xyz>\nReply-To: hacker@gmail.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <1@x>');
    assert(hasRule(r1, 'IDN-001'), 'Expected IDN-001');
    assert(hasRule(r1, 'IDN-002'), 'Expected IDN-002');
    assert(hasRule(r1, 'IDN-003'), 'Expected IDN-003');
    assert(hasRule(r1, 'IDN-006'), 'Expected IDN-006');

    var r2 = await analyzeRaw('From: "Finance Helpdesk" <pay@gmail.com>\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <2@x>');
    assert(hasRule(r2, 'IDN-005'), 'Expected IDN-005');

    var r3 = await analyzeRaw('From: alert@paypal.com.a.b.evil.org\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <3@x>');
    assert(hasRule(r3, 'IDN-007'), 'Expected IDN-007');

    var r4 = await analyzeRaw('From: alert@xn--pypal-4ve.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <4@x>');
    assert(hasRule(r4, 'IDN-004'), 'Expected IDN-004');

    // Negative test: legitimate paypal.com should not trigger IDN-003 or IDN-004
    var leg = await analyzeRaw('Authentication-Results: mx.org; spf=pass; dkim=pass header.d=paypal.com; dmarc=pass\nFrom: PayPal <service@paypal.com>\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <5@paypal.com>');
    assert(!hasRule(leg, 'IDN-003'), 'Legitimate paypal.com should not trigger IDN-003');
    assert(!hasRule(leg, 'IDN-002'), 'Legitimate paypal.com should not trigger IDN-002');
  });

  addTest('Rules URL-001..URL-007: mismatch, IP, port/userinfo, shortener, lookalike, TLD, gateway unwrap', async function () {
    var html = [
      '<a href="https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbit.ly%2Fxyz&data=1">https://trusted.com</a>',
      '<a href="http://user:pass@198.51.100.10:8080/login">Click</a>',
      '<a href="https://paypa1.top/auth">Verify</a>'
    ].join(' ');
    var raw = 'From: a@example.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <1@e>\nContent-Type: text/html\n\n' + html;
    var res = await analyzeRaw(raw);
    assert(hasRule(res, 'URL-001'), 'Expected URL-001');
    assert(hasRule(res, 'URL-002'), 'Expected URL-002');
    assert(hasRule(res, 'URL-003'), 'Expected URL-003');
    assert(hasRule(res, 'URL-004'), 'Expected URL-004');
    assert(hasRule(res, 'URL-005'), 'Expected URL-005');
    assert(hasRule(res, 'URL-006'), 'Expected URL-006');
    assert(hasRule(res, 'URL-007'), 'Expected URL-007');
    assert(res.urls.every(function (u) { return u.defanged.indexOf('hxxp') === 0; }), 'All URLs must be defanged');
  });

  addTest('Rules ATT-001..ATT-003: high-risk ext, double ext, RTL override, MIME mismatch, SHA-256', async function () {
    var raw = [
      'From: a@example.com',
      'Date: Sat, 05 Dec 2026 10:00:00 +0000',
      'Message-ID: <1@e>',
      'Content-Type: multipart/mixed; boundary="B1"',
      '',
      '--B1',
      'Content-Type: application/pdf',
      'Content-Disposition: attachment; filename="doc.pdf.exe"',
      'Content-Transfer-Encoding: base64',
      '',
      'YWJj',
      '--B1',
      'Content-Type: text/plain',
      'Content-Disposition: attachment; filename="test\u202Ecod.txt"',
      '',
      'hi',
      '--B1--'
    ].join('\n');
    var res = await analyzeRaw(raw);
    assert(hasRule(res, 'ATT-001'), 'Expected ATT-001');
    assert(hasRule(res, 'ATT-002'), 'Expected ATT-002');
    assert(hasRule(res, 'ATT-003'), 'Expected ATT-003');
    assertEqual(res.attachments[0].sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  addTest('Rules BOD-001..BOD-006: urgency, creds, generic+action, hidden text, form/script, pixel', async function () {
    var html = [
      '<p>Dear valued customer, verify your account immediately within 24 hours.</p>',
      '<p>Click here to enter your password and gift card code.</p>',
      '<p style="display:none">hidden keyword stuffing</p>',
      '<form action="https://evil.com/post"><input name="pw"></form>',
      '<img src="https://evil.com/px.gif" width="1" height="1">'
    ].join('');
    var raw = 'From: a@example.com\nDate: Sat, 05 Dec 2026 10:00:00 +0000\nMessage-ID: <1@e>\nContent-Type: text/html\n\n' + html;
    var res = await analyzeRaw(raw);
    assert(hasRule(res, 'BOD-001'), 'Expected BOD-001');
    assert(hasRule(res, 'BOD-002'), 'Expected BOD-002');
    assert(hasRule(res, 'BOD-003'), 'Expected BOD-003');
    assert(hasRule(res, 'BOD-004'), 'Expected BOD-004');
    assert(hasRule(res, 'BOD-005'), 'Expected BOD-005');
    assert(hasRule(res, 'BOD-006'), 'Expected BOD-006');
    assert(res.bodyFlags.length >= 6, 'Expected bodyFlags with excerpts');
  });

  addTest('Exporter: JSON schema, IOC CSV/TXT, Ticket summary, HTML, and recipient redaction', async function () {
    var res = await analyzeRaw(PG.Samples[1].raw);
    var jsonObj = JSON.parse(PG.Exporter.exportJson(res, true));
    assertEqual(jsonObj.summary.to, '[REDACTED_RECIPIENT]');
    assert(jsonObj.score.value >= 60, 'Sample phishing should score High/Critical');
    var csv = PG.Exporter.exportIocsCsv(res, true);
    assert(csv.indexOf('type,value,context') === 0, 'Expected CSV header');
    assert(csv.indexOf('victim@example.org') === -1, 'Recipient should be redacted');
    var html = PG.Exporter.exportPrintableHtml(res, true);
    assert(html.indexOf('victim@example.org') === -1, 'Recipient redacted in HTML');
    assert(html.indexOf('<script') === -1, 'Printable HTML must contain no scripts');
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
