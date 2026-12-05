(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});
  var RE = NS.RuleEngine;

  /**
   * Unwrap common security-gateway rewrite URLs (FR-6.5):
   * - Microsoft Defender Safe Links
   * - Proofpoint URL Defense (v1, v2, v3)
   * - Barracuda LinkProtect
   * - Google /url redirect
   */
  function unwrapGatewayUrl(rawUrl) {
    try {
      var u = new URL(rawUrl);
      var host = u.hostname.toLowerCase();

      // Microsoft Safe Links: *.safelinks.protection.outlook.com/?url=...
      if (host.indexOf('safelinks.protection.outlook.com') !== -1) {
        var target = u.searchParams.get('url');
        if (target && /^https?:\/\//i.test(target)) {
          return { unwrapped: target, gateway: 'Microsoft Safe Links' };
        }
      }

      // Proofpoint URL Defense v2 / v1
      if (host.indexOf('urldefense.proofpoint.com') !== -1) {
        var uParam = u.searchParams.get('u');
        if (uParam) {
          var decodedV2 = uParam.replace(/-/g, '%').replace(/_/g, '/');
          try {
            decodedV2 = decodeURIComponent(decodedV2);
          } catch (_e) { /* keep partial */ }
          if (/^https?:\/\//i.test(decodedV2)) {
            return { unwrapped: decodedV2, gateway: 'Proofpoint URL Defense' };
          }
        }
      }

      // Proofpoint v3: https://urldefense.com/v3/__https://example.com/...__;!!...
      if (host === 'urldefense.com' && u.pathname.indexOf('/v3/__') === 0) {
        var endIdx = u.pathname.indexOf('__;', 6);
        if (endIdx > 6) {
          var inner = u.pathname.slice(6, endIdx);
          if (/^https?:\/\//i.test(inner)) {
            return { unwrapped: inner, gateway: 'Proofpoint URL Defense v3' };
          }
        }
      }

      // Barracuda LinkProtect
      if (host.indexOf('linkprotect.cudasvc.com') !== -1) {
        var aParam = u.searchParams.get('a');
        if (aParam && /^https?:\/\//i.test(aParam)) {
          return { unwrapped: aParam, gateway: 'Barracuda LinkProtect' };
        }
      }

      // Google redirect
      if ((host === 'www.google.com' || host === 'google.com') && u.pathname === '/url') {
        var gq = u.searchParams.get('q') || u.searchParams.get('url');
        if (gq && /^https?:\/\//i.test(gq)) {
          return { unwrapped: gq, gateway: 'Google Redirect' };
        }
      }
    } catch (_err) {
      // Invalid URL syntax handled elsewhere
    }
    return null;
  }

  function isIpHost(hostname) {
    if (!hostname) return false;
    var h = hostname.replace(/^\[|\]$/g, '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
    if (/^0x[0-9a-f]+$/i.test(h) || /^\d{8,12}$/.test(h)) return true; // Hex/decimal IPv4
    if (h.indexOf(':') !== -1) return true; // IPv6 literal
    return false;
  }

  function extractVisibleUrlHost(visibleText) {
    if (!visibleText) return null;
    var trimmed = visibleText.trim();
    var m = /^(https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,24})(?:[:/?#]|$)/i.exec(trimmed);
    if (!m) return null;
    // Ensure visible text truly looks like a URL or domain rather than plain prose
    if (!m[1] && trimmed.indexOf(' ') !== -1) return null;
    return m[2].toLowerCase();
  }

  /**
   * Inspect all parsed URLs once and attach flags + produce structured URL objects + findings.
   */
  function analyzeUrls(parsed, config) {
    if (parsed._analyzedUrls) return parsed._analyzedUrls;
    var HeaderParser = NS.HeaderParser;
    var rawList = parsed.urlsRaw || [];
    var analyzed = [];
    var findings = [];
    var ruleCounts = {};

    function addUrlFinding(ruleId, overrides) {
      ruleCounts[ruleId] = (ruleCounts[ruleId] || 0) + 1;
      // Avoid flooding dozens of duplicate findings for repeated tracking links
      if (ruleCounts[ruleId] <= 3) {
        findings.push(RE.makeFinding(config, ruleId, overrides));
      }
    }

    for (var i = 0; i < rawList.length; i++) {
      var item = rawList[i];
      var original = item.original || '';
      if (!/^https?:\/\//i.test(original)) continue;

      var flags = [];
      var gw = unwrapGatewayUrl(original);
      var effectiveUrl = gw ? gw.unwrapped : original;
      if (gw) {
        flags.push('gateway_wrapped:' + gw.gateway);
        addUrlFinding('URL-007', {
          severity: 'Info',
          weight: 0,
          title: 'Unwrapped ' + gw.gateway + ' link',
          explanation: 'A security-gateway wrapped link was decoded offline to inspect the true destination.',
          action: 'Review the unwrapped destination domain shown in the URLs tab.',
          technicalDetail: 'Destination: ' + RE.defangUrl(effectiveUrl)
        });
      }

      var parsedUrl = null;
      var host = '';
      try {
        parsedUrl = new URL(effectiveUrl);
        host = (parsedUrl.hostname || '').toLowerCase();
      } catch (_e) {
        flags.push('malformed_url');
      }

      var orgHost = host ? HeaderParser.getOrganizationalDomain(host) : '';
      var defanged = RE.defangUrl(effectiveUrl);

      // URL-001: Anchor visible text is a URL that differs from actual href destination (FR-6.2)
      if (item.source === 'html-href' && item.visibleText) {
        var visHost = extractVisibleUrlHost(item.visibleText);
        if (visHost && host) {
          var visOrg = HeaderParser.getOrganizationalDomain(visHost);
          if (visOrg !== orgHost && visHost !== host) {
            flags.push('link_text_mismatch');
            addUrlFinding('URL-001', {
              title: 'Link text shows "' + RE.defangHost(visHost) + '" but points to "' + RE.defangHost(host) + '"',
              explanation: 'The visible text of a link claims to go to "' + RE.defangHost(visHost) + '", but clicking it would actually take you to "' + RE.defangHost(host) + '".',
              action: 'Do not click this deceptive link; navigate to the legitimate website by typing its address yourself.',
              technicalDetail: 'Visible="' + item.visibleText + '" -> Href=' + defanged
            });
          }
        }
      }

      // URL-002: IP-address host (FR-6.3)
      if (host && isIpHost(host)) {
        flags.push('ip_host');
        addUrlFinding('URL-002', {
          title: 'URL points directly to an IP address (' + RE.defangHost(host) + ')',
          explanation: 'Legitimate organizations almost never link users directly to a raw IP address instead of a domain name.',
          action: 'Do not open IP-hosted links from emails.',
          technicalDetail: 'Defanged URL: ' + defanged
        });
      }

      // URL-003: Non-standard port, userinfo (user@host), very long, or heavily encoded URL (FR-6.3)
      if (parsedUrl) {
        var suspiciousUrlFeatures = [];
        if (parsedUrl.port && parsedUrl.port !== '80' && parsedUrl.port !== '443') {
          flags.push('non_standard_port:' + parsedUrl.port);
          suspiciousUrlFeatures.push('non-standard port :' + parsedUrl.port);
        }
        if (parsedUrl.username || parsedUrl.password) {
          flags.push('userinfo_in_url');
          suspiciousUrlFeatures.push('embedded userinfo (@ trick)');
        }
        var longThreshold = config.limits.longUrlThreshold || 120;
        // Don't flag long query-heavy tracking URLs on benign img src alone; check href/form or > 250 chars
        if ((item.source !== 'html-img-src' && effectiveUrl.length > longThreshold && suspiciousUrlFeatures.length > 0) ||
            effectiveUrl.length > 350 && item.source === 'html-href') {
          flags.push('very_long_url');
          suspiciousUrlFeatures.push('unusually long URL (' + effectiveUrl.length + ' chars)');
        }
        var pctMatches = effectiveUrl.match(/%[0-9A-Fa-f]{2}/g);
        if (pctMatches && (pctMatches.length * 3) / effectiveUrl.length > (config.limits.encodedCharRatioThreshold || 0.15)) {
          flags.push('heavily_encoded');
          suspiciousUrlFeatures.push('heavy percent-encoding (' + pctMatches.length + ' encoded bytes)');
        }

        if (suspiciousUrlFeatures.length > 0) {
          // Only trigger full URL-003 weight for high-signal obfuscation (userinfo, non-std port, heavy encoding)
          var highSignal = flags.indexOf('userinfo_in_url') !== -1 ||
            suspiciousUrlFeatures.some(function (s) { return s.indexOf('port') !== -1 || s.indexOf('encoding') !== -1; });
          addUrlFinding('URL-003', {
            weight: highSignal ? config.rules['URL-003'].weight : 5,
            severity: highSignal ? 'Medium' : 'Low',
            title: 'Obfuscated or unusual URL structure',
            explanation: 'A link uses ' + suspiciousUrlFeatures.join(', ') + ', a technique sometimes used to disguise the real destination.',
            action: 'Inspect the defanged URL carefully before trusting it.',
            technicalDetail: defanged
          });
        }
      }

      // URL-004: Known URL shortener (FR-6.4)
      if (host && (config.urlShorteners.indexOf(host) !== -1 || config.urlShorteners.indexOf(orgHost) !== -1)) {
        flags.push('url_shortener');
        addUrlFinding('URL-004', {
          title: 'URL shortener hides final destination (' + RE.defangHost(host) + ')',
          explanation: 'The email uses a link shortener ("' + RE.defangHost(host) + '"), hiding where the link actually leads.',
          action: 'Do not click shortened links in unexpected emails.',
          technicalDetail: defanged
        });
      }

      // URL-005: Look-alike and homoglyph checks on every URL host (FR-6.6)
      if (host && !isIpHost(host)) {
        var scriptInfo = RE.analyzeDomainScripts(host);
        var lookalike = RE.detectLookalikeDomain(host, config);
        if (scriptInfo.hasPunycode || scriptInfo.mixedScript || scriptInfo.homoglyphs.length > 0) {
          flags.push('homoglyph_or_punycode');
          addUrlFinding('URL-005', {
            title: 'URL host uses punycode or homoglyph characters (' + RE.defangHost(host) + ')',
            explanation: 'A link points to "' + RE.defangHost(scriptInfo.decoded) + '" which uses internationalized or look-alike characters to mimic another domain.',
            action: 'Do not click this link; report the email as suspected phishing.',
            technicalDetail: 'Defanged: ' + defanged + ' | Decoded host: ' + scriptInfo.decoded
          });
        } else if (lookalike) {
          flags.push('lookalike_domain:' + lookalike.officialDomain);
          addUrlFinding('URL-005', {
            title: 'URL host "' + RE.defangHost(host) + '" imitates "' + lookalike.officialDomain + '"',
            explanation: 'A link points to "' + RE.defangHost(host) + '", which closely mimics the legitimate brand domain "' + lookalike.officialDomain + '".',
            action: 'Do not visit this link or enter any credentials.',
            technicalDetail: lookalike.reason + ' | ' + defanged
          });
        }

        // URL-006: High-risk TLD on href/form action URLs (skip benign image CDNs)
        if (item.source !== 'html-img-src') {
          var tld = host.split('.').pop();
          if (tld && config.highRiskTlds.indexOf(tld) !== -1) {
            flags.push('high_risk_tld:.' + tld);
            addUrlFinding('URL-006', {
              title: 'Link points to high-risk TLD (.' + tld + ')',
              explanation: 'A link in the message leads to "' + RE.defangHost(host) + '", using a top-level domain heavily abused in phishing.',
              action: 'Treat links to unfamiliar .' + tld + ' domains with caution.',
              technicalDetail: defanged
            });
          }
        }
      }

      analyzed.push({
        original: original,
        unwrapped: gw ? gw.unwrapped : null,
        gateway: gw ? gw.gateway : null,
        defanged: defanged,
        host: host,
        visibleText: item.visibleText || '',
        source: item.source || 'text',
        flags: flags
      });
    }

    parsed._analyzedUrls = { urls: analyzed, findings: findings };
    return parsed._analyzedUrls;
  }

  // Register individual URL rules cleanly against the shared URL analyzer (NFR-M2)
  function registerUrlRule(id, desc) {
    RE.registerRule({
      id: id,
      description: desc,
      evaluate: function (parsed, config) {
        var res = analyzeUrls(parsed, config);
        return res.findings.filter(function (f) { return f.ruleId === id; });
      }
    });
  }

  registerUrlRule('URL-001', 'Flag anchors whose visible text is a URL differing from the actual href destination.');
  registerUrlRule('URL-002', 'Flag URLs with IP-address hosts.');
  registerUrlRule('URL-003', 'Flag URLs with non-standard ports, userinfo (@) tricks, excessive length, or heavy encoding.');
  registerUrlRule('URL-004', 'Identify and flag known URL shorteners.');
  registerUrlRule('URL-005', 'Apply look-alike and homoglyph domain checks to every URL host.');
  registerUrlRule('URL-006', 'Flag high-risk top-level domains on URL hosts.');
  registerUrlRule('URL-007', 'Detect and unwrap security-gateway rewritten URLs.');
})(typeof globalThis !== 'undefined' ? globalThis : self);
