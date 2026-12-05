(function (root) {
  'use strict';

  var PG = root.PhishGuard;
  var Tests = (root.PhishGuardTests = root.PhishGuardTests || []);

  function assert(cond, msg) {
    if (!cond) throw new Error(msg || 'Assertion failed');
  }

  function buildEvalDataset200() {
    var emails = [];
    var i;

    // =========================================================================
    // 100 PHISHING EMAILS (10 distinct archetypes x 10 variants)
    // =========================================================================

    // P1 (1..10): Brand look-alike + DMARC/SPF fail + credential lure + deceptive link
    var lookalikeDomains = ['paypa1.com', 'rnlcrosoft.com', 'app1e-id.com', 'g00gle-auth.com', 'arnazon-verify.com', 'netf1ix-billing.com', 'dropbox-secure.xyz', 'chase-alerts.top', 'okta-login.click', 'docusign-view.icu'];
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P1-brand-lookalike-cred',
        raw: [
          'Authentication-Results: mx.corp.org; spf=fail smtp.mailfrom=bounce@' + lookalikeDomains[i] + '; dkim=fail header.d=' + lookalikeDomains[i] + '; dmarc=fail header.from=' + lookalikeDomains[i],
          'Received: from mail.' + lookalikeDomains[i] + ' ([198.51.100.' + (10 + i) + ']) by mx.corp.org; Sat, 05 Dec 2026 10:00:00 +0000',
          'From: Security Alert <security@' + lookalikeDomains[i] + '>',
          'To: staff@corp.org',
          'Subject: Urgent action required: verify your account within 24 hours',
          'Date: Sat, 05 Dec 2026 09:59:50 +0000',
          'Message-ID: <p1-' + i + '@' + lookalikeDomains[i] + '>',
          'Content-Type: text/html; charset="utf-8"',
          '',
          '<p>Dear customer, your account has been suspended. Click here to verify your account and enter your password:</p>',
          '<a href="https://' + lookalikeDomains[i] + '/login">https://www.paypal.com/signin</a>'
        ].join('\n')
      });
    }

    // P2 (11..20): Homoglyph / Punycode sender + DMARC fail + IP URL
    var punyDomains = ['xn--pypal-4ve.com', 'xn--microsft-43a.com', 'xn--pple-43d.com', 'xn--googl-fsa.com', 'xn--amzon-6qa.com', 'xn--ntflix-bua.com', 'xn--chs-gla.com', 'xn--fedx-bpa.com', 'xn--dh-epa.com', 'xn--sk-2ja.com'];
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P2-homoglyph-ip-url',
        raw: [
          'Authentication-Results: mx.corp.org; spf=fail; dkim=none; dmarc=fail',
          'From: Account Services <support@' + punyDomains[i] + '>',
          'To: user@corp.org',
          'Subject: Unauthorized login attempt detected',
          'Date: Sat, 05 Dec 2026 10:05:00 +0000',
          'Message-ID: <p2-' + i + '@' + punyDomains[i] + '>',
          'Content-Type: text/html',
          '',
          '<p>Unauthorized sign-in detected. Sign in to confirm your identity immediately:</p>',
          '<a href="http://203.0.113.' + (50 + i) + ':8443/auth">Sign in now</a>'
        ].join('\n')
      });
    }

    // P3 (21..30): BEC Free-mail Executive Impersonation + Reply-To Mismatch + Urgency + Wire/Giftcard
    for (i = 0; i < 10; i++) {
      var isWire = i % 2 === 0;
      emails.push({
        label: 'phishing',
        archetype: 'P3-bec-wire-giftcard',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=exec.desk' + i + '@gmail.com; dkim=pass header.d=gmail.com; dmarc=pass',
          'From: "CEO Executive Office" <exec.desk' + i + '@gmail.com>',
          'Reply-To: urgent.finance' + i + '@proton.me',
          'To: finance@corp.org',
          'Subject: Urgent action required - confidential request',
          'Date: Sat, 05 Dec 2026 10:10:00 +0000',
          'Message-ID: <p3-' + i + '@gmail.com>',
          'Content-Type: text/plain',
          '',
          'Hi,\nPlease handle this within 24 hours. I need you to process an ' +
            (isWire ? 'urgent wire transfer and confirm bank account details' : 'order of Apple gift cards and send the codes') +
            ' right away.'
        ].join('\n')
      });
    }

    // P4 (31..40): Malicious double-extension or high-risk attachment + SPF fail / missing auth
    var evilExts = ['pdf.exe', 'docx.scr', 'xlsx.js', 'pdf.hta', 'doc.vbs', 'pdf.iso', 'png.lnk', 'txt.bat', 'pdf.docm', 'xls.ps1'];
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P4-malicious-attachment',
        raw: [
          'Authentication-Results: mx.corp.org; spf=fail smtp.mailfrom=docs@inv-portal' + i + '.top; dkim=none; dmarc=fail',
          'From: Billing <billing@inv-portal' + i + '.top>',
          'To: ap@corp.org',
          'Subject: Final Notice: Overdue Invoice Attached',
          'Date: Sat, 05 Dec 2026 10:15:00 +0000',
          'Message-ID: <p4-' + i + '@inv-portal' + i + '.top>',
          'Content-Type: multipart/mixed; boundary="MBOUND' + i + '"',
          '',
          '--MBOUND' + i,
          'Content-Type: text/plain',
          '',
          'Dear customer, review the attached overdue invoice immediately.',
          '--MBOUND' + i,
          'Content-Type: application/pdf',
          'Content-Disposition: attachment; filename="invoice_' + i + '.' + evilExts[i] + '"',
          'Content-Transfer-Encoding: base64',
          '',
          'TVqQAAMAAAAEAAAA',
          '--MBOUND' + i + '--'
        ].join('\n')
      });
    }

    // P5 (41..50): HTML Form + Hidden Text + Link Mismatch + Shortener
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P5-html-form-obfuscation',
        raw: [
          'Authentication-Results: mx.corp.org; spf=softfail; dkim=fail; dmarc=fail',
          'From: "PayPal Support <support@paypal.com>" <alert@mail-hub' + i + '.xyz>',
          'To: user@corp.org',
          'Subject: Verify your account within 24 hours',
          'Date: Sat, 05 Dec 2026 10:20:00 +0000',
          'Message-ID: <p5-' + i + '@mail-hub' + i + '.xyz>',
          'Content-Type: text/html',
          '',
          '<p>Dear user, please enter your password below:</p>',
          '<form action="http://198.51.100.' + (80 + i) + '/harvest"><input type="password"></form>',
          '<a href="https://bit.ly/fake' + i + '">https://paypal.com/verify</a>',
          '<span style="display:none">benign text padding</span>'
        ].join('\n')
      });
    }

    // P6 (51..60): Subdomain brand abuse + SafeLinks wrapped shortener + credential lure
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P6-subdomain-brand-abuse',
        raw: [
          'Authentication-Results: mx.corp.org; spf=fail; dkim=none; dmarc=fail',
          'From: Microsoft 365 <no-reply@microsoft.login.auth.badsite' + i + '.top>',
          'To: employee@corp.org',
          'Subject: Password expiration notice - verify immediately',
          'Date: Sat, 05 Dec 2026 10:25:00 +0000',
          'Message-ID: <p6-' + i + '@badsite' + i + '.top>',
          'Content-Type: text/html',
          '',
          '<p>Your account will be suspended within 24 hours. Enter your password and MFA one-time code:</p>',
          '<a href="https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Ftinyurl.com%2Fphish' + i + '&data=05">https://login.microsoftonline.com</a>'
        ].join('\n')
      });
    }

    // P7 (61..70): Display name email spoof + Reply-To mismatch + high-risk TLD URL + credential request
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P7-displayname-spoof',
        raw: [
          'From: "IT Helpdesk <it@corp.org>" <help' + i + '@portal-reset.click>',
          'Reply-To: harvest' + i + '@mail.com',
          'To: employee@corp.org',
          'Subject: Mandatory VPN password reset within 24 hours',
          'Date: Sat, 05 Dec 2026 10:30:00 +0000',
          'Message-ID: <p7-' + i + '@portal-reset.click>',
          'Content-Type: text/html',
          '',
          '<p>Dear user, reset your password now to avoid losing access:</p>',
          '<a href="https://corp-vpn-reset.xyz/login?u=' + i + '">https://vpn.corp.org/reset</a>'
        ].join('\n')
      });
    }

    // P8 (71..80): RTL override filename + missing auth + urgency
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P8-rtl-attachment',
        raw: [
          'From: HR Payroll <payroll@hr-notices' + i + '.work>',
          'Reply-To: hr-docs' + i + '@gmail.com',
          'To: staff@corp.org',
          'Subject: Urgent action required: Updated bonus schedule',
          'Date: Sat, 05 Dec 2026 10:35:00 +0000',
          'Message-ID: <p8-' + i + '@hr-notices' + i + '.work>',
          'Content-Type: multipart/mixed; boundary="RTLB' + i + '"',
          '',
          '--RTLB' + i,
          'Content-Type: text/plain',
          '',
          'Dear employee, failure to respond within 24 hours will delay your payment. Open attached file.',
          '--RTLB' + i,
          'Content-Type: application/octet-stream',
          'Content-Disposition: attachment; filename="bonus\u202Efdp.exe"',
          'Content-Transfer-Encoding: base64',
          '',
          'TVqQ',
          '--RTLB' + i + '--'
        ].join('\n')
      });
    }

    // P9 (81..90): Multiple forged Auth-Results + non-monotonic hops + lookalike URL
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P9-forged-auth-headers',
        raw: [
          'Authentication-Results: mx.corp.org; spf=fail; dkim=fail; dmarc=fail',
          'Authentication-Results: fake-internal.org; spf=pass; dkim=pass; dmarc=pass',
          'Received: from relay.bad.org ([198.51.100.9' + i + ']) by mx.corp.org; Sat, 05 Dec 2026 10:00:00 +0000',
          'Received: from fakehelo.net (otherhost.org [198.51.100.8' + i + ']) by relay.bad.org; Sat, 05 Dec 2026 10:20:00 +0000',
          'From: Apple Support <support@apple-support' + i + '.buzz>',
          'To: user@corp.org',
          'Subject: Your Apple ID has been locked - verify immediately',
          'Date: Sat, 05 Dec 2026 10:40:00 +0000',
          'Message-ID: <p9-' + i + '@apple-support' + i + '.buzz>',
          'Content-Type: text/html',
          '',
          '<p>Update your payment details immediately:</p>',
          '<a href="https://app1e-support' + i + '.buzz/unlock">https://appleid.apple.com</a>'
        ].join('\n')
      });
    }

    // P10 (91..100): HTML attachment phish + userinfo @ URL + SPF fail
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'phishing',
        archetype: 'P10-html-att-userinfo-url',
        raw: [
          'Authentication-Results: mx.corp.org; spf=fail; dkim=none; dmarc=fail',
          'From: DocuSign Alerts <alerts@docusign-docs' + i + '.icu>',
          'To: user@corp.org',
          'Subject: Urgent: Document awaiting signature within 24 hours',
          'Date: Sat, 05 Dec 2026 10:45:00 +0000',
          'Message-ID: <p10-' + i + '@docusign-docs' + i + '.icu>',
          'Content-Type: multipart/mixed; boundary="HATT' + i + '"',
          '',
          '--HATT' + i,
          'Content-Type: text/html',
          '',
          '<p>Sign in to verify your account:</p><a href="https://docusign.com@evil-login' + i + '.top/view">Open Document</a>',
          '--HATT' + i,
          'Content-Type: text/html',
          'Content-Disposition: attachment; filename="secure_doc_' + i + '.html"',
          '',
          '<form action="https://evil-login' + i + '.top/post"><input name="pw"></form>',
          '--HATT' + i + '--'
        ].join('\n')
      });
    }

    // =========================================================================
    // 100 LEGITIMATE EMAILS (10 distinct archetypes x 10 variants)
    // =========================================================================

    // L1 (1..10): Authentic corporate/team correspondence
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L1-corporate-chat',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=colleague' + i + '@acme-corp.com; dkim=pass header.d=acme-corp.com header.s=s1; dmarc=pass (p=REJECT) header.from=acme-corp.com',
          'Received: from mail.acme-corp.com (mail.acme-corp.com [192.0.2.' + (10 + i) + ']) by mx.corp.org with ESMTPS; Sat, 05 Dec 2026 09:00:00 +0000',
          'From: Jordan Lee <colleague' + i + '@acme-corp.com>',
          'To: team@corp.org',
          'Subject: Project sync notes for Sprint ' + (i + 1),
          'Date: Sat, 05 Dec 2026 08:59:55 +0000',
          'Message-ID: <l1-' + i + '@acme-corp.com>',
          'Content-Type: text/plain; charset="utf-8"',
          '',
          'Hi team,\nHere are the notes from this morning\'s planning meeting. See https://acme-corp.com/docs/sprint-' + i + ' for details.\nBest,\nJordan'
        ].join('\n')
      });
    }

    // L2 (11..20): Legitimate bulk newsletter via ESP (different Return-Path, aligned DKIM, tracking pixel, remote images)
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L2-legit-esp-newsletter',
        raw: [
          'Return-Path: <bounce-' + i + '@em.sendgrid.net>',
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=em.sendgrid.net; dkim=pass header.d=techweekly.org header.s=s1; dmarc=pass (p=QUARANTINE) header.from=techweekly.org',
          'DKIM-Signature: v=1; a=rsa-sha256; d=techweekly.org; s=s1; h=from:to:subject:date',
          'From: Tech Weekly <digest@techweekly.org>',
          'To: reader@corp.org',
          'Subject: Weekly Engineering Digest #' + (100 + i),
          'Date: Sat, 05 Dec 2026 09:10:00 +0000',
          'Message-ID: <l2-' + i + '@techweekly.org>',
          'Content-Type: text/html; charset="utf-8"',
          '',
          '<p>Top engineering articles this week:</p>',
          '<p><a href="https://techweekly.org/issues/' + i + '?utm_source=email">Read Issue #' + (100 + i) + '</a></p>',
          '<img src="https://cdn.techweekly.org/banner.png" width="600" height="120" alt="Banner">',
          '<img src="https://track.techweekly.org/open.gif" width="1" height="1" alt="">'
        ].join('\n')
      });
    }

    // L3 (21..30): Authentic GitHub / DevOps notification
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L3-github-notif',
        raw: [
          'Return-Path: <noreply@github.com>',
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com header.s=pf2023; dmarc=pass (p=REJECT) header.from=github.com',
          'From: GitHub <notifications@github.com>',
          'To: dev@corp.org',
          'Subject: [org/repo] Pull Request #' + (400 + i) + ' merged',
          'Date: Sat, 05 Dec 2026 09:20:00 +0000',
          'Message-ID: <l3-' + i + '@github.com>',
          'Content-Type: text/plain',
          '',
          'Pull request #' + (400 + i) + ' was merged into main.\nView diff: https://github.com/org/repo/pull/' + (400 + i)
        ].join('\n')
      });
    }

    // L4 (31..40): Legitimate password reset / verification from authentic domain (with DMARC+DKIM+SPF pass)
    var legBrands = ['google.com', 'github.com', 'stripe.com', 'slack.com', 'zoom.us', 'okta.com', 'dropbox.com', 'adobe.com', 'atlassian.com', 'cloudflare.com'];
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L4-legit-password-reset',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=' + legBrands[i] + '; dkim=pass header.d=' + legBrands[i] + '; dmarc=pass (p=REJECT) header.from=' + legBrands[i],
          'From: Security <no-reply@' + legBrands[i] + '>',
          'To: user@corp.org',
          'Subject: Password reset confirmation',
          'Date: Sat, 05 Dec 2026 09:30:00 +0000',
          'Message-ID: <l4-' + i + '@' + legBrands[i] + '>',
          'Content-Type: text/html',
          '',
          '<p>We received a request to reset your password. If you made this request, click below:</p>',
          '<a href="https://' + legBrands[i] + '/reset?token=abc' + i + '">https://' + legBrands[i] + '/reset</a>'
        ].join('\n')
      });
    }

    // L5 (41..50): Legitimate banking / billing receipt from official domain
    var legFin = ['paypal.com', 'chase.com', 'americanexpress.com', 'stripe.com', 'apple.com', 'amazon.com', 'microsoft.com', 'netflix.com', 'linkedin.com', 'salesforce.com'];
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L5-legit-billing-receipt',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=' + legFin[i] + '; dkim=pass header.d=' + legFin[i] + '; dmarc=pass (p=REJECT) header.from=' + legFin[i],
          'From: Billing <receipts@' + legFin[i] + '>',
          'To: customer@corp.org',
          'Subject: Your monthly statement is ready',
          'Date: Sat, 05 Dec 2026 09:35:00 +0000',
          'Message-ID: <l5-' + i + '@' + legFin[i] + '>',
          'Content-Type: text/plain',
          '',
          'Thank you for being a customer. Review your statement at https://' + legFin[i] + '/billing.'
        ].join('\n')
      });
    }

    // L6 (51..60): Legitimate forwarded email with ARC pass
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L6-legit-arc-forward',
        raw: [
          'Authentication-Results: mx.corp.org; arc=pass; spf=pass smtp.mailfrom=lists.university.edu; dkim=pass header.d=university.edu; dmarc=pass',
          'ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=lists.university.edu',
          'From: Prof. Smith <smith@university.edu>',
          'Sender: seminar-bounces@lists.university.edu',
          'To: seminar@lists.university.edu',
          'Subject: Seminar reading list for week ' + (i + 1),
          'Date: Sat, 05 Dec 2026 09:40:00 +0000',
          'Message-ID: <l6-' + i + '@university.edu>',
          'Content-Type: text/plain',
          '',
          'Please find the reading list at https://university.edu/courses/week-' + (i + 1) + '.'
        ].join('\n')
      });
    }

    // L7 (61..70): Legitimate PDF attachment with matching Content-Type
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L7-legit-pdf-attachment',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=vendor' + i + '.org; dkim=pass header.d=vendor' + i + '.org; dmarc=pass',
          'From: Accounts <accounts@vendor' + i + '.org>',
          'To: ap@corp.org',
          'Subject: Monthly Statement #' + (200 + i),
          'Date: Sat, 05 Dec 2026 09:45:00 +0000',
          'Message-ID: <l7-' + i + '@vendor' + i + '.org>',
          'Content-Type: multipart/mixed; boundary="LEG' + i + '"',
          '',
          '--LEG' + i,
          'Content-Type: text/plain',
          '',
          'Hello, attached is your monthly PDF statement.',
          '--LEG' + i,
          'Content-Type: application/pdf',
          'Content-Disposition: attachment; filename="statement_' + i + '.pdf"',
          'Content-Transfer-Encoding: base64',
          '',
          'JVBERi0xLjQK',
          '--LEG' + i + '--'
        ].join('\n')
      });
    }

    // L8 (71..80): Legitimate non-English UTF-8 email
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L8-legit-non-english',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=partner' + i + '.de; dkim=pass header.d=partner' + i + '.de; dmarc=pass',
          'From: =?UTF-8?Q?M=C3=BCller_GmbH?= <info@partner' + i + '.de>',
          'To: kontakt@corp.org',
          'Subject: =?UTF-8?Q?Besprechungsprotokoll_?= #' + i,
          'Date: Sat, 05 Dec 2026 09:50:00 +0100',
          'Message-ID: <l8-' + i + '@partner' + i + '.de>',
          'Content-Type: text/plain; charset="utf-8"',
          '',
          'Guten Tag,\nVielen Dank für das angenehme Gespräch heute.\nMit freundlichen Grüßen'
        ].join('\n')
      });
    }

    // L9 (81..90): Legitimate personal email from Gmail (no corporate impersonation)
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L9-legit-personal-gmail',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=alex.martin' + i + '@gmail.com; dkim=pass header.d=gmail.com; dmarc=pass',
          'From: Alex Martin <alex.martin' + i + '@gmail.com>',
          'To: friend@corp.org',
          'Subject: Weekend hiking plan',
          'Date: Sat, 05 Dec 2026 09:55:00 +0000',
          'Message-ID: <l9-' + i + '@mail.gmail.com>',
          'Content-Type: text/plain',
          '',
          'Hey! Are we still on for Saturday morning at 8am? Let me know if you want to carpool.'
        ].join('\n')
      });
    }

    // L10 (91..100): Legitimate SafeLinks-rewritten corporate email (clean underlying domain)
    for (i = 0; i < 10; i++) {
      emails.push({
        label: 'legitimate',
        archetype: 'L10-legit-safelinks',
        raw: [
          'Authentication-Results: mx.corp.org; spf=pass smtp.mailfrom=partner-org' + i + '.com; dkim=pass header.d=partner-org' + i + '.com; dmarc=pass',
          'From: Partner Team <team@partner-org' + i + '.com>',
          'To: user@corp.org',
          'Subject: Updated API documentation',
          'Date: Sat, 05 Dec 2026 09:58:00 +0000',
          'Message-ID: <l10-' + i + '@partner-org' + i + '.com>',
          'Content-Type: text/html',
          '',
          '<p>Please see our updated API docs:</p>',
          '<a href="https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpartner-org' + i + '.com%2Fdocs&data=05">https://partner-org' + i + '.com/docs</a>'
        ].join('\n')
      });
    }

    return emails;
  }

  Tests.push({
    suite: 'Acceptance (200-Email Eval)',
    name: '200 labelled emails (100 phishing, 100 legitimate): >= 90% detection at High+ and <= 5% false positives at High+',
    fn: async function () {
      var dataset = buildEvalDataset200();
      var phishTotal = 0;
      var phishDetected = 0;
      var legitTotal = 0;
      var legitFalsePos = 0;
      var misses = [];
      var fps = [];

      for (var i = 0; i < dataset.length; i++) {
        var item = dataset[i];
        var res = await PG.Analyzer.analyzeEmail(item.raw, { forceMainThread: true, skipYield: true });
        var isHighOrCrit = res.score.value >= 60;
        if (item.label === 'phishing') {
          phishTotal++;
          if (isHighOrCrit) phishDetected++;
          else misses.push(item.archetype + ' (score=' + res.score.value + ')');
        } else {
          legitTotal++;
          if (isHighOrCrit) {
            legitFalsePos++;
            fps.push(item.archetype + ' (score=' + res.score.value + ')');
          }
        }
      }

      assert(phishTotal === 100 && legitTotal === 100, 'Expected 100/100 split');
      var tpr = (phishDetected / phishTotal) * 100;
      var fpr = (legitFalsePos / legitTotal) * 100;

      root.__EVAL_200_METRICS__ = {
        phishTotal: phishTotal,
        phishDetected: phishDetected,
        detectionRatePct: tpr,
        legitTotal: legitTotal,
        legitFalsePos: legitFalsePos,
        falsePositiveRatePct: fpr,
        misses: misses.slice(0, 5),
        fps: fps.slice(0, 5)
      };

      assert(tpr >= 90, 'Phishing detection rate ' + tpr + '% is below 90%. Misses: ' + misses.slice(0, 5).join(', '));
      assert(fpr <= 5, 'False positive rate ' + fpr + '% exceeds 5%. FPs: ' + fps.slice(0, 5).join(', '));
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
