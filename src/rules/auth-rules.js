(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});
  var RE = NS.RuleEngine;

  // AUTH-001: DMARC fail (FR-4.1, FR-4.5)
  RE.registerRule({
    id: 'AUTH-001',
    description: 'Flag failed DMARC authentication checks.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.present) return [];
      if (auth.dmarc !== 'fail') return [];

      var detail = 'dmarc=fail';
      if (auth.dmarcPolicy) detail += ' (policy p=' + auth.dmarcPolicy + ')';
      if (auth.dmarcDisposition) detail += ' disposition=' + auth.dmarcDisposition;

      return [RE.makeFinding(config, 'AUTH-001', {
        title: 'DMARC check failed',
        explanation: 'The receiving server reported that this email failed DMARC verification, meaning the sender domain could not be authenticated.',
        action: 'Do not trust the apparent sender; verify via an independent channel and report if unexpected.',
        technicalDetail: detail
      })];
    }
  });

  // AUTH-002: SPF fail (hard) (FR-4.1, FR-4.2)
  RE.registerRule({
    id: 'AUTH-002',
    description: 'Flag hard SPF failure.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.present) return [];
      if (auth.spf !== 'fail') return [];
      return [RE.makeFinding(config, 'AUTH-002', {
        title: 'SPF check failed (hard fail)',
        explanation: 'The sending server IP is explicitly unauthorized by the domain\'s SPF policy.',
        action: 'Treat the email as potentially spoofed unless a valid forwarded ARC chain explains the relay.',
        technicalDetail: 'spf=fail' + (auth.spfDomain ? ' (domain: ' + auth.spfDomain + ')' : '')
      })];
    }
  });

  // AUTH-003: SPF softfail / temperror / permerror
  RE.registerRule({
    id: 'AUTH-003',
    description: 'Flag SPF softfail, temperror, or permerror outcomes.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.present) return [];
      if (auth.spf !== 'softfail' && auth.spf !== 'permerror' && auth.spf !== 'temperror') return [];
      return [RE.makeFinding(config, 'AUTH-003', {
        title: 'SPF returned ' + auth.spf,
        explanation: 'The sending server did not cleanly pass SPF validation (' + auth.spf + '), reducing confidence in the sender.',
        action: 'Check DKIM and DMARC results and inspect the sender address carefully.',
        technicalDetail: 'spf=' + auth.spf + (auth.spfDomain ? ' (domain: ' + auth.spfDomain + ')' : '')
      })];
    }
  });

  // AUTH-004: DKIM fail or misaligned (FR-4.1, FR-4.3)
  RE.registerRule({
    id: 'AUTH-004',
    description: 'Flag DKIM failures or DKIM d= domain misalignment against the From domain.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.present) return [];
      var failed = auth.dkim === 'fail' || auth.dkim === 'permerror' || auth.dkim === 'temperror';
      var misaligned = auth.alignment && auth.alignment.dkim === 'misaligned';
      // Don't double-penalize harmless third-party ESP signing if DMARC already passed cleanly
      if (!failed && misaligned && auth.dmarc === 'pass') return [];
      if (!failed && !misaligned) return [];

      var reason = failed
        ? 'DKIM signature verification returned "' + auth.dkim + '"'
        : 'DKIM signing domain (' + (auth.dkimDomain || 'unknown') + ') is not aligned with the From domain';

      return [RE.makeFinding(config, 'AUTH-004', {
        title: failed ? 'DKIM verification failed' : 'DKIM domain misaligned with From address',
        explanation: reason + ', meaning the sender domain has not cryptographically vouched for this message.',
        action: 'Be cautious, especially if the message requests sensitive actions or links to login pages.',
        technicalDetail: 'dkim=' + auth.dkim + ', d=' + (auth.dkimDomain || 'none') + ', alignment=' + auth.alignment.dkim
      })];
    }
  });

  // AUTH-005: SPF alignment check (FR-4.4)
  RE.registerRule({
    id: 'AUTH-005',
    description: 'Flag SPF domain misalignment between Return-Path/smtp.mailfrom and From domain.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.present) return [];
      if (!auth.alignment || auth.alignment.spf !== 'misaligned') return [];
      // Legitimate bulk mail often uses an ESP Return-Path while passing DMARC via aligned DKIM
      if (auth.dmarc === 'pass' && auth.alignment.dkim === 'aligned') {
        return [RE.makeFinding(config, 'AUTH-005', {
          severity: 'Info',
          weight: 0,
          title: 'SPF bounce domain differs from From (covered by aligned DKIM/DMARC)',
          explanation: 'The Return-Path domain (' + auth.spfDomain + ') differs from the From domain, which is normal for third-party mailing services when DKIM and DMARC pass.',
          action: 'No action required on this indicator alone; verify content if unexpected.',
          technicalDetail: 'Return-Path/SPF domain=' + auth.spfDomain + ', DMARC=pass, DKIM=aligned'
        })];
      }
      return [RE.makeFinding(config, 'AUTH-005', {
        title: 'SPF domain misaligned with From address',
        explanation: 'The Return-Path / MAIL FROM domain (' + (auth.spfDomain || 'unknown') + ') does not match the visible From domain, and DMARC/DKIM did not establish alignment.',
        action: 'Verify the sender carefully through a trusted channel.',
        technicalDetail: 'spf=' + auth.spf + ', spfDomain=' + auth.spfDomain + ', spfAlignment=misaligned'
      })];
    }
  });

  // AUTH-006: Missing authentication results (FR-4.7)
  RE.registerRule({
    id: 'AUTH-006',
    description: 'State clearly when authentication results are absent and note reduced confidence.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (auth && auth.hasAuthResultsHeader) return [];
      if (auth && auth.receivedSpf && auth.dkimSignatures && auth.dkimSignatures.length > 0) return [];
      return [RE.makeFinding(config, 'AUTH-006', {
        title: 'Authentication results absent (reduced confidence)',
        explanation: 'No Authentication-Results header was found. Without receiving-server SPF, DKIM, and DMARC checks, sender authenticity cannot be verified offline.',
        action: 'Export the complete original email (.eml) including top-most mail server headers if possible, and verify the sender independently.',
        technicalDetail: 'Authentication-Results headers: 0'
      })];
    }
  });

  // AUTH-007: Multiple Authentication-Results headers warning (FR-4.8)
  RE.registerRule({
    id: 'AUTH-007',
    description: 'Warn when multiple Authentication-Results headers exist as earlier ones may be injected.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.multipleAuthResultsWarning) return [];
      return [RE.makeFinding(config, 'AUTH-007', {
        title: 'Multiple Authentication-Results headers detected',
        explanation: 'This email contains ' + auth.authResultsCount + ' Authentication-Results headers. Attackers sometimes inject fake Authentication-Results headers; only the topmost instance added by your receiving server should be trusted.',
        action: 'Confirm the topmost Authentication-Results header belongs to your own mail provider.',
        technicalDetail: auth.allAuthResults.map(function (r, idx) {
          return '#' + (idx + 1) + ' (' + (r.authservId || 'unknown') + '): spf=' + r.spf + ' dkim=' + r.dkim + ' dmarc=' + r.dmarc;
        }).join(' | ')
      })];
    }
  });

  // AUTH-008: ARC chain status (FR-4.6)
  RE.registerRule({
    id: 'AUTH-008',
    description: 'Report Authenticated Received Chain (ARC) status when ARC headers are present.',
    evaluate: function (parsed, config) {
      var auth = parsed.auth;
      if (!auth || !auth.arc) return [];
      var failed = auth.arc === 'fail';
      return [RE.makeFinding(config, 'AUTH-008', {
        severity: failed ? 'Medium' : 'Info',
        weight: failed ? 8 : 0,
        title: 'ARC chain validation status: ' + auth.arc,
        explanation: failed
          ? 'The Authenticated Received Chain (ARC) validation reported "fail", indicating intermediate forwarding integrity could not be verified.'
          : 'ARC headers are present with chain validation status "' + auth.arc + '" across ' + auth.arcSeals.length + ' seal(s).',
        action: failed ? 'Treat forwarded authentication claims with caution.' : 'Informational forwarding metadata.',
        technicalDetail: auth.arcSeals.map(function (s) {
          return 'i=' + s.instance + ' cv=' + s.cv + ' d=' + s.domain;
        }).join('; ')
      })];
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
