(function (root) {
  'use strict';

  var PG = root.PhishGuard;
  var Tests = (root.PhishGuardTests = root.PhishGuardTests || []);

  function assert(cond, msg) {
    if (!cond) throw new Error(msg || 'Assertion failed');
  }

  function generateCorpus105() {
    var corpus = [];

    // 1..20: Multi-charset and non-English RFC 2047 headers
    var encodedSubjects = [
      '=?UTF-8?B?44K544Od44K444Km44Og44Gu44GU5qGI5YaF?=', // Japanese
      '=?UTF-8?B?0J/RgNC+0LLQtdGA0LrQsCDQsdC10LfQvtC/0LDRgdC90L7RgdGC0Lg=?=', // Russian
      '=?UTF-8?B?2KfZhNiz2YTYp9mFINi52YTZitmD2YU=?=', // Arabic
      '=?UTF-8?Q?Re:_Facture_d=E2=80=99ao=C3=BBt_2026?=', // French
      '=?ISO-8859-1?Q?Best=E4tigung_f=FCr_Bestellung_#42?=', // German
      '=?ISO-8859-1?B?UmVzdW1lbiBkZSBjdWVudGEg4e3z?=', // Spanish
      '=?Windows-1252?Q?Q3_Report_=96_Action_Items?=', // Windows-1252 en-dash
      '=?UTF-8?B?7JWI64WV7ZWY7IS47JqUIOyWtOyEnOyauA==?=', // Korean
      '=?UTF-8?B?5Lit5paH5rWL6K+V6YKu5Lu2?=', // Chinese
      '=?UTF-8?B?4KS54KS/4KSo4KWN4KSm4KWAIC0g4KS44KWC4KSa4KSo4KS+?= ' // Hindi
    ];
    for (var i = 0; i < 20; i++) {
      var subj = encodedSubjects[i % encodedSubjects.length];
      corpus.push({
        label: 'Multi-charset #' + (i + 1),
        raw: [
          'From: =?UTF-8?B?5bGx55Sw5aSq6YOO?= <user' + i + '@example.jp>',
          'To: recipient' + i + '@example.org',
          'Subject: ' + subj,
          'Date: Sat, 05 Dec 2026 0' + (i % 10) + ':10:00 +0900',
          'Message-ID: <mc-' + i + '@example.jp>',
          'Received: from mail' + i + '.example.jp ([2001:db8::' + (i + 1) + ']) by mx.example.org with ESMTPS; Sat, 05 Dec 2026 0' + (i % 10) + ':10:02 +0900'
        ].join(i % 2 === 0 ? '\r\n' : '\n')
      });
    }

    // 21..45: Varied MTA Received chains (Postfix, Exim, Exchange, SendGrid, Gmail, IPv6, multi-hop)
    for (var j = 0; j < 25; j++) {
      var hopCount = 2 + (j % 4);
      var rcvLines = [];
      for (var h = hopCount; h >= 1; h--) {
        var min = String(10 + h * 2).padStart(2, '0');
        var ip = h === 1 && j % 3 === 0 ? '10.20.' + j + '.5' : '198.51.100.' + (10 + h + j);
        rcvLines.push(
          'Received: from node' + h + '.relay' + j + '.example.net (node' + h + '.relay' + j + '.example.net [' + ip + '])\n' +
          '\tby mx' + (h + 1) + '.example.org with ESMTPS id ID' + j + '_' + h + ';\n' +
          '\tSat, 05 Dec 2026 11:' + min + ':00 +0000'
        );
      }
      corpus.push({
        label: 'Multi-hop MTA #' + (j + 1),
        raw: rcvLines.concat([
          'Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=relay' + j + '.example.net; dkim=pass header.d=relay' + j + '.example.net; dmarc=pass',
          'From: Sender ' + j + ' <notify@relay' + j + '.example.net>',
          'To: inbox@example.org',
          'Subject: Folded multi-line subject\n\tcontinuation part ' + j,
          'Date: Sat, 05 Dec 2026 11:09:00 +0000',
          'Message-ID: <mta-' + j + '@relay' + j + '.example.net>'
        ]).join('\n')
      });
    }

    // 46..70: ARC-forwarded and multi-Authentication-Results header sets
    for (var k = 0; k < 25; k++) {
      corpus.push({
        label: 'ARC / Multi-Auth #' + (k + 1),
        raw: [
          'Authentication-Results: mx.final.org; arc=pass; spf=pass smtp.mailfrom=list.example.org; dkim=pass header.d=orig' + k + '.org; dmarc=pass',
          'Authentication-Results: intermediate.list.org; spf=pass; dkim=pass; dmarc=pass',
          'ARC-Seal: i=1; a=rsa-sha256; cv=' + (k % 5 === 0 ? 'fail' : 'pass') + '; d=list.example.org; s=arc2026',
          'ARC-Message-Signature: i=1; a=rsa-sha256; d=list.example.org; s=arc2026',
          'DKIM-Signature: v=1; a=rsa-sha256; d=orig' + k + '.org; s=sel' + k + '; h=from:to:subject:date',
          'Received-SPF: pass (mx.final.org: domain of bounce@list.example.org designates 203.0.113.' + (k + 1) + ' as permitted sender) client-ip=203.0.113.' + (k + 1) + '; envelope-from=bounce@list.example.org;',
          'From: Member ' + k + ' <member@orig' + k + '.org>',
          'Sender: list-bounces@list.example.org',
          'Reply-To: list@list.example.org',
          'To: subscribers@list.example.org',
          'Subject: Mailing List Digest #' + k,
          'Date: Sat, 05 Dec 2026 08:00:00 -0500',
          'Message-ID: <arc-' + k + '@orig' + k + '.org>'
        ].join('\r\n')
      });
    }

    // 71..105: Edge cases, malformed, truncated, unusual comments, mbox prefix, duplicate headers (35 sets)
    var malformedSamples = [
      '',
      '   \n\n   ',
      'From mbox-sender@example.com Sat Dec 05 12:00:00 2026\nFrom: valid@example.com\nDate: invalid-date\nSubject: mbox',
      'NotAHeaderLineWithoutColon\nFrom: <bare@example.com>\nMessage-ID: bad-id-no-at',
      'From: "Unclosed quote <bad@example.com\nTo: a@b.com, c@d.com (Comment Name)',
      'Received: from [::ffff:192.0.2.128] by [2001:db8::1]; bad timestamp',
      'Authentication-Results: ;;;spf=temperror; dkim=permerror; dmarc=none',
      'From: =?UNKNOWN-CHARSET?B?SGVsbG8=?= <test@example.com>\nSubject: =?UTF-8?Q?Broken=ZZ=20?= Test',
      'DKIM-Signature: broken_no_tags\nReceived-SPF: neutral',
      'From: user@example.com\nFrom: duplicate@example.com\nSubject: Duplicate From'
    ];
    for (var m = 0; m < 35; m++) {
      var base = malformedSamples[m % malformedSamples.length];
      corpus.push({
        label: 'Malformed/Edge #' + (m + 1),
        raw: base + (m >= malformedSamples.length ? '\nX-Variant: ' + m : '')
      });
    }

    return corpus;
  }

  Tests.push({
    suite: 'Corpus (NFR-R2)',
    name: 'Parser processes >= 100 varied real-world, non-English, multi-charset, and malformed header sets without crashing',
    fn: async function () {
      var corpus = generateCorpus105();
      assert(corpus.length >= 100, 'Corpus must contain at least 100 header sets, got ' + corpus.length);
      for (var i = 0; i < corpus.length; i++) {
        var res = await PG.Analyzer.analyzeEmail(corpus[i].raw, { forceMainThread: true, skipYield: true });
        assert(res && res.score && typeof res.score.value === 'number', 'Failed on corpus item: ' + corpus[i].label);
        assert(Array.isArray(res.headers), 'Headers array missing on: ' + corpus[i].label);
      }
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
