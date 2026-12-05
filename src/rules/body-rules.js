(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});
  var RE = NS.RuleEngine;

  function ensureBodyFlags(parsed) {
    if (!parsed.bodyFlags) parsed.bodyFlags = [];
    return parsed.bodyFlags;
  }

  function extractSnippet(text, index, matchLen) {
    var start = Math.max(0, index - 40);
    var end = Math.min(text.length, index + matchLen + 60);
    var prefix = start > 0 ? '...' : '';
    var suffix = end < text.length ? '...' : '';
    return prefix + text.slice(start, end).replace(/\s+/g, ' ').trim() + suffix;
  }

  function scanPatterns(text, patterns) {
    var matches = [];
    for (var i = 0; i < patterns.length; i++) {
      var re = patterns[i];
      var m = re.exec(text);
      if (m) {
        matches.push({
          phrase: m[0],
          excerpt: extractSnippet(text, m.index, m[0].length)
        });
      }
    }
    return matches;
  }

  var URGENCY_PATTERNS = [
    /\b(?:verify|confirm|update|validate)\s+(?:your\s+)?(?:account|identity|information|details)\s+(?:immediately|now|today|within\s+\d+\s+(?:hours?|minutes?|days?))/i,
    /\b(?:account|access|service)\s+(?:has\s+been|will\s+be|is)\s+(?:suspended|locked|restricted|terminated|deactivated|closed)/i,
    /\b(?:urgent|immediate)\s+(?:action|attention|response)\s+required\b/i,
    /\bfinal\s+(?:notice|warning|reminder)\b/i,
    /\bwithin\s+(?:24|48|12)\s+hours?\b/i,
    /\bunauthorized\s+(?:login|sign-?in|activity|transaction|access)\s+(?:detected|attempt)\b/i,
    /\bfailure\s+to\s+(?:verify|respond|update|comply)\s+(?:will|may)\s+result\b/i
  ];

  var CREDENTIAL_PAYMENT_PATTERNS = [
    /\b(?:enter|confirm|verify|update|re-?enter|reset)\s+(?:your\s+)?(?:password|passcode|pin|credentials|login|ssn|social\s+security)\b/i,
    /\b(?:click\s+(?:here|below)|sign\s+in|log\s+in)\s+to\s+(?:verify|confirm|restore|unlock|secure)\s+(?:your\s+)?account\b/i,
    /\b(?:wire\s+transfer|bank\s+account\s+details|routing\s+number|iban|swift\s+code|ach\s+transfer)\b/i,
    /\b(?:gift\s+card|itunes\s+card|google\s+play\s+card|steam\s+card|amazon\s+card)s?\b/i,
    /\b(?:update|verify)\s+(?:your\s+)?(?:billing|payment|credit\s+card|debit\s+card)\s+(?:information|details|method)\b/i,
    /\b(?:invoice|overdue\s+payment|outstanding\s+balance)\s+(?:attached|enclosed|due\s+immediately)\b/i,
    /\b(?:mfa|2fa|two-factor|one-time\s+(?:code|passcode|password)|otp)\b/i
  ];

  var GENERIC_GREETING_PATTERN = /\b(?:dear\s+(?:valued\s+)?(?:customer|user|member|client|account\s+holder|sir\/madam|beneficiary)|hello\s+dear|attention\s*:)\b/i;
  var ACTION_REQUEST_PATTERN = /\b(?:click|verify|confirm|update|download|open|reply|send|log\s*in|sign\s*in|complete|review\s+the\s+attached)\b/i;

  // BOD-001: Urgency and pressure language (FR-8.1, FR-8.7)
  RE.registerRule({
    id: 'BOD-001',
    description: 'Detect urgency and pressure language in subject or body with matching excerpt.',
    evaluate: function (parsed, config) {
      if (!parsed.meta.hasBody && !parsed.summary.subject) return [];
      var bodyFlags = ensureBodyFlags(parsed);
      var combined = ((parsed.summary.subject || '') + '\n' + (parsed.body.combinedText || '')).slice(0, config.limits.maxBodyScanChars);
      var hits = scanPatterns(combined, URGENCY_PATTERNS);
      if (hits.length === 0) return [];

      bodyFlags.push({ ruleId: 'BOD-001', excerpt: hits[0].excerpt });
      return [RE.makeFinding(config, 'BOD-001', {
        title: 'Urgency or account-suspension pressure language',
        explanation: 'The message uses urgent deadlines or threats of account suspension to pressure quick action without verification.',
        action: 'Slow down and check your account directly via the official app or website rather than reacting to the email.',
        technicalDetail: 'Matched excerpt: "' + hits[0].excerpt + '"'
      })];
    }
  });

  // BOD-002: Requests for credentials, payment details, gift cards, or wire transfers (FR-8.2, FR-8.7)
  RE.registerRule({
    id: 'BOD-002',
    description: 'Detect requests for credentials, payment details, gift cards, or wire transfers.',
    evaluate: function (parsed, config) {
      if (!parsed.meta.hasBody && !parsed.summary.subject) return [];
      var bodyFlags = ensureBodyFlags(parsed);
      var combined = ((parsed.summary.subject || '') + '\n' + (parsed.body.combinedText || '')).slice(0, config.limits.maxBodyScanChars);
      var hits = scanPatterns(combined, CREDENTIAL_PAYMENT_PATTERNS);
      if (hits.length === 0) return [];

      bodyFlags.push({ ruleId: 'BOD-002', excerpt: hits[0].excerpt });
      return [RE.makeFinding(config, 'BOD-002', {
        title: 'Request for credentials, payment details, or funds transfer',
        explanation: 'The message asks for login credentials, MFA codes, payment details, gift cards, or wire transfers.',
        action: 'Never submit passwords, payment details, or wire transfers based on an email request without out-of-band confirmation.',
        technicalDetail: 'Matched excerpt: "' + hits[0].excerpt + '"'
      })];
    }
  });

  // BOD-003: Generic greeting combined with action request (FR-8.3, FR-8.7)
  RE.registerRule({
    id: 'BOD-003',
    description: 'Detect generic greetings combined with action requests.',
    evaluate: function (parsed, config) {
      if (!parsed.meta.hasBody) return [];
      var bodyFlags = ensureBodyFlags(parsed);
      var text = (parsed.body.combinedText || '').slice(0, config.limits.maxBodyScanChars);
      var gMatch = GENERIC_GREETING_PATTERN.exec(text);
      if (!gMatch) return [];
      var aMatch = ACTION_REQUEST_PATTERN.exec(text);
      if (!aMatch) return [];

      var excerpt = extractSnippet(text, gMatch.index, gMatch[0].length);
      bodyFlags.push({ ruleId: 'BOD-003', excerpt: excerpt });
      return [RE.makeFinding(config, 'BOD-003', {
        title: 'Generic greeting combined with an action request',
        explanation: 'The email addresses you with a generic greeting ("' + gMatch[0] + '") while prompting you to "' + aMatch[0] + '".',
        action: 'Trusted institutions typically address account holders by name or verifiable account identifiers.',
        technicalDetail: 'Excerpt: "' + excerpt + '"'
      })];
    }
  });

  // BOD-004: Hidden text, zero-width characters, tiny or same-color text (FR-8.4, FR-8.7)
  RE.registerRule({
    id: 'BOD-004',
    description: 'Detect hidden text, zero-width characters, and tiny or same-colour-as-background text in HTML.',
    evaluate: function (parsed, config) {
      if (!parsed.meta.hasBody) return [];
      var bodyFlags = ensureBodyFlags(parsed);
      var hidden = (parsed.body && parsed.body.hiddenTextExcerpts) || [];
      var rawCombined = (parsed.body.combinedText || '').slice(0, config.limits.maxBodyScanChars);

      var zwMatch = /[\u200B\u200C\u200D\uFEFF\u2060]{2,}/.exec(rawCombined);
      var findings = [];

      if (hidden.length > 0) {
        var excerpt = hidden[0].reason + ': "' + hidden[0].excerpt + '"';
        bodyFlags.push({ ruleId: 'BOD-004', excerpt: excerpt });
        findings.push(RE.makeFinding(config, 'BOD-004', {
          title: 'Hidden or invisible text in HTML body',
          explanation: 'The HTML email contains text styled to be invisible (' + hidden[0].reason + '), a technique often used to evade spam/phishing filters.',
          action: 'Treat hidden HTML content as a strong evasion signal.',
          technicalDetail: excerpt
        }));
      } else if (zwMatch) {
        var zwExcerpt = extractSnippet(rawCombined, zwMatch.index, zwMatch[0].length);
        bodyFlags.push({ ruleId: 'BOD-004', excerpt: 'Zero-width characters near: ' + zwExcerpt });
        findings.push(RE.makeFinding(config, 'BOD-004', {
          title: 'Zero-width obfuscation characters in body text',
          explanation: 'The body contains repeated invisible zero-width Unicode characters used to break up keywords from security scanners.',
          action: 'Treat obfuscated message text with suspicion.',
          technicalDetail: 'Near: "' + zwExcerpt + '"'
        }));
      }

      return findings;
    }
  });

  // BOD-005: Embedded forms and scripts in HTML body (FR-8.5, FR-8.7)
  RE.registerRule({
    id: 'BOD-005',
    description: 'Detect embedded HTML forms and scripts in the email body.',
    evaluate: function (parsed, config) {
      if (!parsed.meta.hasBody) return [];
      var bodyFlags = ensureBodyFlags(parsed);
      var forms = (parsed.body && parsed.body.forms) || [];
      var scripts = (parsed.body && parsed.body.scripts) || [];
      if (forms.length === 0 && scripts.length === 0) return [];

      var parts = [];
      if (forms.length > 0) parts.push(forms.length + ' <form> element(s) (action: ' + forms[0].action + ')');
      if (scripts.length > 0) parts.push(scripts.length + ' script/event handler(s)');

      var excerpt = forms.length > 0 ? forms[0].excerpt : scripts[0].excerpt;
      bodyFlags.push({ ruleId: 'BOD-005', excerpt: excerpt });
      return [RE.makeFinding(config, 'BOD-005', {
        title: 'Embedded HTML form or script in message body',
        explanation: 'The email HTML contains ' + parts.join(' and ') + '. Scripts and forms inside emails are commonly used for credential harvesting or browser attacks.',
        action: 'Never submit forms inside an email; this tool strips and does not execute them.',
        technicalDetail: 'Excerpt: ' + excerpt
      })];
    }
  });

  // BOD-006: Remote image references, including 1x1 tracking pixels (FR-8.6, FR-8.7)
  RE.registerRule({
    id: 'BOD-006',
    description: 'Flag remote image references, including 1x1 tracking pixels.',
    evaluate: function (parsed, config) {
      if (!parsed.meta.hasBody) return [];
      var bodyFlags = ensureBodyFlags(parsed);
      var remoteImages = (parsed.body && parsed.body.remoteImages) || [];
      var pixels = (parsed.body && parsed.body.trackingPixels) || [];
      if (remoteImages.length === 0) return [];

      var firstDefanged = RE.defangUrl(pixels[0] || remoteImages[0].src);
      var excerpt = pixels.length > 0
        ? pixels.length + ' tracking pixel(s), e.g. ' + firstDefanged
        : remoteImages.length + ' remote image(s), e.g. ' + firstDefanged;

      bodyFlags.push({ ruleId: 'BOD-006', excerpt: excerpt });
      return [RE.makeFinding(config, 'BOD-006', {
        title: pixels.length > 0
          ? 'Remote images and 1x1 tracking pixel detected'
          : 'Remote image references detected (' + remoteImages.length + ')',
        explanation: pixels.length > 0
          ? 'The HTML body includes ' + remoteImages.length + ' external image(s) including ' + pixels.length + ' tiny tracking pixel(s) that reveal when you open the email.'
          : 'The HTML body references ' + remoteImages.length + ' remote image(s). Loading remote images can confirm your email address is active.',
        action: 'Remote images are blocked here and never loaded.',
        technicalDetail: excerpt
      })];
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
