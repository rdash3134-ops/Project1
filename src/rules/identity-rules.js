(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});
  var RE = NS.RuleEngine;

  function ensureIdentityState(parsed) {
    if (!parsed.identity) {
      parsed.identity = { mismatches: [], lookalikes: [], homoglyphs: [] };
    }
    return parsed.identity;
  }

  // IDN-001: Compare domains of From, Reply-To, Return-Path, Sender (FR-5.1)
  RE.registerRule({
    id: 'IDN-001',
    description: 'Compare domains of From, Reply-To, Return-Path, and Sender and flag mismatches.',
    evaluate: function (parsed, config) {
      var idState = ensureIdentityState(parsed);
      var addrs = parsed.summary.addresses;
      var fromAddr = addrs.from[0];
      if (!fromAddr || !fromAddr.domain) return [];

      var findings = [];
      var auth = parsed.auth || {};
      var dmarcPassedAligned = auth.dmarc === 'pass' && auth.alignment && auth.alignment.dkim === 'aligned';

      var replyTo = addrs.replyTo[0];
      if (replyTo && replyTo.domain && replyTo.orgDomain !== fromAddr.orgDomain) {
        var rMsg = 'From (' + fromAddr.domain + ') differs from Reply-To (' + replyTo.domain + ')';
        idState.mismatches.push({ field: 'Reply-To', fromDomain: fromAddr.domain, otherDomain: replyTo.domain });
        findings.push(RE.makeFinding(config, 'IDN-001', {
          title: 'Reply-To domain differs from From domain',
          explanation: 'Replies to this message will be sent to "' + replyTo.domain + '" instead of the displayed sender domain "' + fromAddr.domain + '".',
          action: 'Check carefully before replying or sharing any information.',
          technicalDetail: rMsg
        }));
      }

      var returnPath = addrs.returnPath[0];
      if (returnPath && returnPath.domain && returnPath.orgDomain !== fromAddr.orgDomain) {
        idState.mismatches.push({ field: 'Return-Path', fromDomain: fromAddr.domain, otherDomain: returnPath.domain });
        // Mitigate false positives on legitimate bulk/ESP mail when DMARC+DKIM pass cleanly
        if (!dmarcPassedAligned) {
          findings.push(RE.makeFinding(config, 'IDN-001', {
            weight: 8,
            title: 'Return-Path domain differs from From domain',
            explanation: 'The technical bounce address domain ("' + returnPath.domain + '") does not match the From domain ("' + fromAddr.domain + '").',
            action: 'Verify whether a legitimate mailing service is sending on behalf of the organization.',
            technicalDetail: 'From=' + fromAddr.domain + ' vs Return-Path=' + returnPath.domain
          }));
        }
      }

      var sender = addrs.sender[0];
      if (sender && sender.domain && sender.orgDomain !== fromAddr.orgDomain && !dmarcPassedAligned) {
        idState.mismatches.push({ field: 'Sender', fromDomain: fromAddr.domain, otherDomain: sender.domain });
        findings.push(RE.makeFinding(config, 'IDN-001', {
          weight: 8,
          title: 'Sender header domain differs from From domain',
          explanation: 'The Sender header specifies "' + sender.domain + '", which differs from the visible From domain "' + fromAddr.domain + '".',
          action: 'Confirm whether this was sent via a delegated mailbox or mailing list.',
          technicalDetail: 'From=' + fromAddr.domain + ' vs Sender=' + sender.domain
        }));
      }

      return findings;
    }
  });

  // IDN-002: Display name contains an email address or brand differing from actual domain (FR-5.2)
  RE.registerRule({
    id: 'IDN-002',
    description: 'Flag display names containing an email address or brand name differing from the actual sender domain.',
    evaluate: function (parsed, config) {
      var idState = ensureIdentityState(parsed);
      var fromAddr = parsed.summary.addresses.from[0];
      if (!fromAddr || !fromAddr.displayName || !fromAddr.domain) return [];

      var disp = fromAddr.displayName;
      var dispLower = disp.toLowerCase();

      // 1. Embedded email address in display name
      var embeddedEmail = /([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})/.exec(disp);
      if (embeddedEmail) {
        var embeddedDomain = embeddedEmail[1].split('@')[1].toLowerCase();
        var HeaderParser = NS.HeaderParser;
        if (HeaderParser.getOrganizationalDomain(embeddedDomain) !== fromAddr.orgDomain) {
          idState.mismatches.push({ field: 'DisplayName', fromDomain: fromAddr.domain, otherDomain: embeddedDomain });
          return [RE.makeFinding(config, 'IDN-002', {
            title: 'Display name contains a different email address',
            explanation: 'The sender\'s display name shows "' + embeddedEmail[1] + '", but the real sending address is "' + fromAddr.address + '".',
            action: 'Treat this as likely impersonation and verify through another channel.',
            technicalDetail: 'Display="' + disp + '" vs actual=' + fromAddr.address
          })];
        }
      }

      // 2. Protected brand name in display name while actual domain is unrelated
      var brands = config.protectedBrands || [];
      for (var i = 0; i < brands.length; i++) {
        var b = brands[i];
        var brandRe = new RegExp('\\b' + b.brand + '\\b', 'i');
        if (brandRe.test(dispLower)) {
          var isOfficial = b.domains.some(function (official) {
            return fromAddr.domain === official ||
              (fromAddr.domain.length > official.length && fromAddr.domain.slice(-(official.length + 1)) === '.' + official);
          });
          if (!isOfficial) {
            idState.mismatches.push({ field: 'DisplayNameBrand', fromDomain: fromAddr.domain, otherDomain: b.domains[0] });
            return [RE.makeFinding(config, 'IDN-002', {
              title: 'Display name references "' + b.brand + '" from unrelated domain',
              explanation: 'The display name mentions "' + b.brand + '", but the email actually comes from "' + fromAddr.domain + '".',
              action: 'Do not trust brand claims in the display name; verify directly on the official website.',
              technicalDetail: 'Display="' + disp + '" vs actual domain=' + fromAddr.domain
            })];
          }
        }
      }

      return [];
    }
  });

  // IDN-003: Look-alike sender domain (FR-5.3)
  RE.registerRule({
    id: 'IDN-003',
    description: 'Detect look-alike sender domains using edit distance, character substitution, and known brand list.',
    evaluate: function (parsed, config) {
      var idState = ensureIdentityState(parsed);
      var fromAddr = parsed.summary.addresses.from[0];
      if (!fromAddr || !fromAddr.domain) return [];

      var match = RE.detectLookalikeDomain(fromAddr.domain, config);
      if (!match) return [];

      idState.lookalikes.push({ domain: fromAddr.domain, target: match.officialDomain, reason: match.reason });
      return [RE.makeFinding(config, 'IDN-003', {
        title: 'Look-alike sender domain impersonating ' + match.officialDomain,
        explanation: 'The sender domain "' + RE.defangHost(fromAddr.domain) + '" closely resembles the legitimate domain "' + match.officialDomain + '". ' + match.reason + '.',
        action: 'Do not click links or reply; report this suspected domain spoofing attempt.',
        technicalDetail: 'From domain=' + fromAddr.domain + ' | Target=' + match.officialDomain + ' | ' + match.reason
      })];
    }
  });

  // IDN-004: Mixed-script, homoglyph, and punycode (xn--) domains (FR-5.4)
  RE.registerRule({
    id: 'IDN-004',
    description: 'Detect mixed-script characters, homoglyphs, and punycode (xn--) in sender domain.',
    evaluate: function (parsed, config) {
      var idState = ensureIdentityState(parsed);
      var fromAddr = parsed.summary.addresses.from[0];
      if (!fromAddr || !fromAddr.domain) return [];

      var info = RE.analyzeDomainScripts(fromAddr.domain);
      if (!info.hasPunycode && !info.mixedScript && info.homoglyphs.length === 0) return [];

      idState.homoglyphs.push({
        domain: fromAddr.domain,
        decoded: info.decoded,
        hasPunycode: info.hasPunycode,
        mixedScript: info.mixedScript,
        homoglyphs: info.homoglyphs
      });

      var reasons = [];
      if (info.hasPunycode) reasons.push('uses Punycode (xn--) encoding ("' + info.decoded + '")');
      if (info.mixedScript) reasons.push('mixes character scripts (' + info.scripts.join(' + ') + ')');
      if (info.homoglyphs.length > 0) {
        reasons.push('contains visually confusable homoglyph character(s): ' + info.homoglyphs.map(function (h) {
          return h.codePoint + ' (~"' + h.looksLike + '")';
        }).join(', '));
      }

      return [RE.makeFinding(config, 'IDN-004', {
        title: 'Internationalized / homoglyph characters in sender domain',
        explanation: 'The sender domain "' + RE.defangHost(fromAddr.domain) + '" ' + reasons.join(' and ') + '. Attackers use visually identical characters from other alphabets to imitate trusted brands.',
        action: 'Treat this email as high risk and verify the sender independently.',
        technicalDetail: 'Raw=' + fromAddr.domain + ' | Decoded=' + info.decoded + ' | Skeleton=' + info.skeleton
      })];
    }
  });

  // IDN-005: Free-mail provider sending as a corporate or brand identity (FR-5.5)
  RE.registerRule({
    id: 'IDN-005',
    description: 'Flag free-mail providers sending as a corporate or brand identity.',
    evaluate: function (parsed, config) {
      var fromAddr = parsed.summary.addresses.from[0];
      if (!fromAddr || !fromAddr.domain || !fromAddr.displayName) return [];

      var freeList = config.freeMailDomains || [];
      if (freeList.indexOf(fromAddr.domain) === -1 && freeList.indexOf(fromAddr.orgDomain) === -1) {
        return [];
      }

      var dispLower = fromAddr.displayName.toLowerCase();
      var roleWords = config.corporateRoleKeywords || [];
      var matchedRole = null;
      for (var i = 0; i < roleWords.length; i++) {
        if (dispLower.indexOf(roleWords[i]) !== -1) {
          matchedRole = roleWords[i];
          break;
        }
      }
      var hasCorporateSuffix = /\b(inc|llc|ltd|corp|corporation|gmbh|plc|bank|department|ministry|university)\b/i.test(dispLower);

      if (!matchedRole && !hasCorporateSuffix) return [];

      return [RE.makeFinding(config, 'IDN-005', {
        title: 'Free-mail address claiming corporate or official role',
        explanation: 'The sender uses a free consumer email service ("' + fromAddr.domain + '") while displaying a corporate/official name ("' + fromAddr.displayName + '").',
        action: 'Legitimate organizations rarely send official notices from free webmail accounts. Verify via an official contact.',
        technicalDetail: 'Display="' + fromAddr.displayName + '" | Free-mail domain=' + fromAddr.domain
      })];
    }
  });

  // IDN-006: Suspicious or high-risk TLD (FR-5.6)
  RE.registerRule({
    id: 'IDN-006',
    description: 'Flag suspicious or high-risk top-level domains from configuration.',
    evaluate: function (parsed, config) {
      var fromAddr = parsed.summary.addresses.from[0];
      if (!fromAddr || !fromAddr.domain) return [];
      var parts = fromAddr.domain.split('.');
      var tld = parts[parts.length - 1];
      if (!tld) return [];
      var risky = config.highRiskTlds || [];
      if (risky.indexOf(tld) === -1) return [];

      return [RE.makeFinding(config, 'IDN-006', {
        title: 'Sender uses high-risk top-level domain (.' + tld + ')',
        explanation: 'The sender domain "' + RE.defangHost(fromAddr.domain) + '" ends in ".' + tld + '", a top-level domain frequently abused in phishing campaigns.',
        action: 'Scrutinize the sender and do not interact with unexpected links or attachments.',
        technicalDetail: 'Sender domain=' + fromAddr.domain + ' | TLD=.' + tld
      })];
    }
  });

  // IDN-007: Excessive subdomain depth or brand names used as subdomains (FR-5.7)
  RE.registerRule({
    id: 'IDN-007',
    description: 'Flag excessive subdomain depth and brand names used as subdomains of unrelated domains.',
    evaluate: function (parsed, config) {
      var fromAddr = parsed.summary.addresses.from[0];
      if (!fromAddr || !fromAddr.domain) return [];

      var labels = fromAddr.domain.split('.').filter(Boolean);
      var maxDepth = config.limits.excessiveSubdomainDepth || 4;
      var orgDomain = fromAddr.orgDomain;
      var subPart = labels.slice(0, Math.max(0, labels.length - orgDomain.split('.').length)).join('.');

      var brandInSub = null;
      if (subPart) {
        var brands = config.protectedBrands || [];
        for (var i = 0; i < brands.length; i++) {
          var b = brands[i];
          var isOfficial = b.domains.some(function (off) { return orgDomain === off; });
          if (!isOfficial && subPart.indexOf(b.brand) !== -1) {
            brandInSub = b.brand;
            break;
          }
        }
      }

      if (!brandInSub && labels.length <= maxDepth) return [];

      var title = brandInSub
        ? 'Brand name "' + brandInSub + '" used as subdomain of unrelated domain'
        : 'Excessive subdomain depth in sender address (' + labels.length + ' levels)';
      var explanation = brandInSub
        ? 'The sender domain puts "' + brandInSub + '" in a subdomain while the actual controlling domain is "' + RE.defangHost(orgDomain) + '".'
        : 'The sender domain "' + RE.defangHost(fromAddr.domain) + '" has ' + labels.length + ' domain labels, which is unusually deep and can obscure the true domain.';

      return [RE.makeFinding(config, 'IDN-007', {
        title: title,
        explanation: explanation,
        action: 'Always read the rightmost registrable domain ("' + RE.defangHost(orgDomain) + '") rather than left-hand subdomains.',
        technicalDetail: 'Full domain=' + fromAddr.domain + ' | Registrable domain=' + orgDomain
      })];
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
