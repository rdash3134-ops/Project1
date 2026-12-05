(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});
  var RE = NS.RuleEngine;

  // HDR-001: Missing or malformed mandatory headers (FR-2.5)
  RE.registerRule({
    id: 'HDR-001',
    description: 'Flag missing or malformed mandatory headers (Date, From, Message-ID).',
    evaluate: function (parsed, config) {
      var missing = parsed.summary.missingMandatory || [];
      var malformed = parsed.summary.malformedMandatory || [];
      if (missing.length === 0 && malformed.length === 0) return [];

      var parts = [];
      if (missing.length) parts.push('Missing: ' + missing.join(', '));
      if (malformed.length) parts.push('Malformed: ' + malformed.join(', '));

      return [RE.makeFinding(config, 'HDR-001', {
        title: 'Missing or malformed mandatory headers',
        explanation: 'Standard emails are required by RFC 5322 to include valid From, Date, and Message-ID headers. ' + parts.join('; ') + '.',
        action: 'Verify whether the headers were truncated during copying, or treat the message as suspicious if it arrived like this.',
        technicalDetail: parts.join(' | ')
      })];
    }
  });

  // HDR-002: Future or implausibly old Date header relative to Received timestamps (FR-2.6)
  RE.registerRule({
    id: 'HDR-002',
    description: 'Flag a Date header that is in the future or implausibly old relative to Received timestamps.',
    evaluate: function (parsed, config) {
      var anomaly = parsed.summary.dateAnomaly;
      if (!anomaly) return [];
      var desc = anomaly === 'future'
        ? 'The Date header is significantly in the future compared to server timestamps.'
        : 'The Date header is more than 30 days older than the earliest Received hop timestamp.';
      return [RE.makeFinding(config, 'HDR-002', {
        title: anomaly === 'future' ? 'Date header set in the future' : 'Implausibly old Date header',
        explanation: desc + ' Forged or misconfigured sending tools frequently produce anomalous Date headers.',
        action: 'Check the Delivery Path tab to compare the claimed Date with actual mail-server timestamps.',
        technicalDetail: 'Claimed Date: ' + (parsed.summary.date || '(none)')
      })];
    }
  });

  // HOP-001: Excessive delay between hops (FR-3.3)
  RE.registerRule({
    id: 'HOP-001',
    description: 'Highlight delays between mail hops exceeding the configurable threshold.',
    evaluate: function (parsed, config, opts) {
      var threshold = (opts && typeof opts.hopDelayThresholdSec === 'number')
        ? opts.hopDelayThresholdSec
        : config.limits.hopDelayThresholdSec;
      var findings = [];
      var hops = parsed.hops || [];
      for (var i = 0; i < hops.length; i++) {
        if (hops[i].flags && hops[i].flags.indexOf('excessive_delay') !== -1) {
          findings.push(RE.makeFinding(config, 'HOP-001', {
            title: 'Long delivery delay at hop ' + hops[i].index + ' (' + Math.round(hops[i].delaySec / 60) + ' min)',
            explanation: 'There was a delay of ' + hops[i].delaySec + ' seconds (threshold: ' + threshold + 's) before hop ' + hops[i].index + ' received the message.',
            action: 'Inspect the Delivery Path timeline to see if the email was queued, greylisted, or relayed through an unusual server.',
            technicalDetail: 'Hop ' + hops[i].index + ': from ' + (hops[i].from || 'unknown') + ' by ' + (hops[i].by || 'unknown') + ' (+' + hops[i].delaySec + 's)'
          }));
        }
      }
      return findings;
    }
  });

  // HOP-002: Non-monotonic timestamps across hops (FR-3.4)
  RE.registerRule({
    id: 'HOP-002',
    description: 'Flag non-monotonic timestamps across Received hops.',
    evaluate: function (parsed, config) {
      var hops = parsed.hops || [];
      var badHops = hops.filter(function (h) {
        return h.flags && h.flags.indexOf('non_monotonic_timestamp') !== -1;
      });
      if (badHops.length === 0) return [];
      return [RE.makeFinding(config, 'HOP-002', {
        title: 'Non-monotonic timestamps in delivery path',
        explanation: 'A later mail server recorded an earlier timestamp than the previous server. While small clock drift can occur, large reversals can indicate forged Received headers.',
        action: 'Verify the topmost Received headers added by your own mail server and treat earlier hops with caution.',
        technicalDetail: badHops.map(function (h) {
          return 'Hop ' + h.index + ' (' + h.delaySec + 's)';
        }).join(', ')
      })];
    }
  });

  // HOP-003: HELO/EHLO vs reverse-DNS mismatch (FR-3.6)
  RE.registerRule({
    id: 'HOP-003',
    description: 'Flag a mismatch between HELO/EHLO name and reverse-DNS name where both are present.',
    evaluate: function (parsed, config) {
      var hops = parsed.hops || [];
      var mismatches = hops.filter(function (h) {
        return h.flags && h.flags.indexOf('helo_rdns_mismatch') !== -1;
      });
      if (mismatches.length === 0) return [];
      return [RE.makeFinding(config, 'HOP-003', {
        title: 'HELO/EHLO name mismatches reverse-DNS hostname',
        explanation: 'A sending mail server announced a HELO/EHLO identity that does not match its reverse-DNS hostname, which can happen with spoofed or compromised senders.',
        action: 'Check whether the mismatch occurred at an external relay or an internal hop.',
        technicalDetail: mismatches.map(function (h) {
          return 'Hop ' + h.index + ': HELO=' + h.helo + ' vs rDNS=' + h.rdns;
        }).join('; ')
      })];
    }
  });

  // HOP-004: Originating IP classification (FR-3.5) - informational context
  RE.registerRule({
    id: 'HOP-004',
    description: 'Identify the originating IP address and classify it (public, private, loopback, reserved).',
    evaluate: function (parsed, config) {
      var hops = parsed.hops || [];
      var originHop = null;
      for (var i = 0; i < hops.length; i++) {
        if (hops[i].ip) {
          originHop = hops[i];
          break;
        }
      }
      if (!originHop) return [];
      var isNonPublic = originHop.ipType !== 'public';
      return [RE.makeFinding(config, 'HOP-004', {
        severity: 'Info',
        weight: 0,
        title: 'Originating IP identified: ' + RE.defangHost(originHop.ip) + ' (' + originHop.ipType + ')',
        explanation: isNonPublic
          ? 'The earliest Recorded IP (' + RE.defangHost(originHop.ip) + ') is a ' + originHop.ipType + ' address, which typically reflects an internal submission or webmail hop before reaching the public internet.'
          : 'The earliest Recorded IP in the delivery chain is ' + RE.defangHost(originHop.ip) + ' (public).',
        action: 'Use the defanged IP for internal log correlation if investigating further.',
        technicalDetail: 'Hop ' + originHop.index + ' IP=' + originHop.ip + ' classification=' + originHop.ipType
      })];
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
