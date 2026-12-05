(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  function getEncoding() { return NS.Encoding; }
  function getConfig() { return NS.CONFIG; }

  function capField(str, maxLen) {
    var limit = maxLen || (getConfig() ? getConfig().limits.maxFieldLength : 32768);
    if (typeof str !== 'string') return '';
    return str.length > limit ? str.slice(0, limit) : str;
  }

  /**
   * Extract registrable / organizational domain heuristic (handles common 2-level ccTLDs).
   */
  function getOrganizationalDomain(domain) {
    if (!domain) return '';
    var d = domain.toLowerCase().trim().replace(/\.+$/, '');
    var parts = d.split('.').filter(Boolean);
    if (parts.length <= 2) return d;
    var twoLevelCc = {
      'co.uk': 1, 'org.uk': 1, 'ac.uk': 1, 'gov.uk': 1, 'com.au': 1, 'net.au': 1,
      'org.au': 1, 'co.in': 1, 'firm.in': 1, 'gov.in': 1, 'co.jp': 1, 'ne.jp': 1,
      'or.jp': 1, 'com.br': 1, 'com.mx': 1, 'co.nz': 1, 'co.za': 1, 'com.sg': 1,
      'com.hk': 1, 'com.cn': 1, 'com.tw': 1, 'com.tr': 1, 'com.ar': 1
    };
    var lastTwo = parts.slice(-2).join('.');
    if (twoLevelCc[lastTwo] && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  /**
   * Split raw email text into header block and body block, detecting headers-only vs headers+body (FR-1.4).
   */
  function splitHeaderAndBody(normalizedText) {
    if (!normalizedText) {
      return { headerText: '', bodyText: '', hasBody: false, warnings: [] };
    }
    // Strip optional leading mbox "From " line
    var text = normalizedText;
    if (/^From [^\n]*\n/.test(text)) {
      text = text.replace(/^From [^\n]*\n/, '');
    }
    var blankIdx = text.indexOf('\n\n');
    if (blankIdx === -1) {
      // Check if input is headers only or body without headers
      var firstLines = text.split('\n').slice(0, 5);
      var looksLikeHeaders = firstLines.some(function (line) {
        return /^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}:/.test(line);
      });
      if (looksLikeHeaders) {
        return { headerText: text, bodyText: '', hasBody: false, warnings: [] };
      }
      return {
        headerText: '',
        bodyText: text,
        hasBody: text.trim().length > 0,
        warnings: ['Input does not appear to contain RFC 5322 headers; treating input as body text.']
      };
    }
    var headerText = text.slice(0, blankIdx);
    var bodyText = text.slice(blankIdx + 2);
    return {
      headerText: headerText,
      bodyText: bodyText,
      hasBody: bodyText.trim().length > 0,
      warnings: []
    };
  }

  /**
   * Unfold RFC 5322 multi-line headers and parse into ordered name/value pairs (FR-1.5, FR-2.1, FR-2.2).
   */
  function parseHeaders(headerText) {
    var Encoding = getEncoding();
    var maxHeaders = getConfig() ? getConfig().limits.maxHeaderCount : 500;
    var headers = [];
    var warnings = [];
    if (!headerText || !headerText.trim()) {
      return { headers: headers, warnings: warnings };
    }

    var lines = headerText.split('\n');
    var current = null;

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line === '') continue;

      // Folded continuation line (starts with SP or HTAB)
      if ((line[0] === ' ' || line[0] === '\t') && current !== null) {
        current.rawValue = capField(current.rawValue + ' ' + line.trim());
        continue;
      }

      var colonIdx = line.indexOf(':');
      if (colonIdx > 0) {
        var rawName = line.slice(0, colonIdx).trim();
        if (/^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,80}$/.test(rawName)) {
          if (headers.length >= maxHeaders) {
            warnings.push('Header count exceeded ' + maxHeaders + '; remaining headers truncated.');
            break;
          }
          var val = capField(line.slice(colonIdx + 1).trim());
          current = {
            name: rawName,
            lowerName: rawName.toLowerCase(),
            rawValue: val,
            decodedValue: ''
          };
          headers.push(current);
          continue;
        }
      }

      // Malformed header line
      if (current !== null) {
        current.rawValue = capField(current.rawValue + ' ' + line.trim());
      } else {
        warnings.push('Malformed header line ignored: ' + capField(line, 120));
      }
    }

    for (var j = 0; j < headers.length; j++) {
      headers[j].decodedValue = capField(Encoding.decodeRfc2047(headers[j].rawValue));
    }

    return { headers: headers, warnings: warnings };
  }

  function getHeaderValues(headers, lowerName) {
    var target = lowerName.toLowerCase();
    var out = [];
    for (var i = 0; i < headers.length; i++) {
      if (headers[i].lowerName === target) out.push(headers[i]);
    }
    return out;
  }

  function getFirstHeader(headers, lowerName) {
    var target = lowerName.toLowerCase();
    for (var i = 0; i < headers.length; i++) {
      if (headers[i].lowerName === target) return headers[i];
    }
    return null;
  }

  /**
   * Parse RFC 5322 address list safely without ReDoS (NFR-S6).
   */
  function parseAddressList(headerVal) {
    if (!headerVal || typeof headerVal !== 'string') return [];
    var text = capField(headerVal, 8192).trim();
    if (!text) return [];

    // Split on commas outside double quotes and angle brackets
    var parts = [];
    var buf = '';
    var inQuotes = false;
    var angleDepth = 0;
    for (var i = 0; i < text.length; i++) {
      var ch = text[i];
      if (ch === '\\' && inQuotes && i + 1 < text.length) {
        buf += ch + text[i + 1];
        i++;
        continue;
      }
      if (ch === '"') {
        inQuotes = !inQuotes;
        buf += ch;
      } else if (!inQuotes && ch === '<') {
        angleDepth++;
        buf += ch;
      } else if (!inQuotes && ch === '>' && angleDepth > 0) {
        angleDepth--;
        buf += ch;
      } else if (!inQuotes && angleDepth === 0 && ch === ',') {
        if (buf.trim()) parts.push(buf.trim());
        buf = '';
      } else {
        buf += ch;
      }
    }
    if (buf.trim()) parts.push(buf.trim());

    var results = [];
    for (var p = 0; p < parts.length; p++) {
      var item = parts[p];
      var lt = item.lastIndexOf('<');
      var gt = item.lastIndexOf('>');
      var displayName = '';
      var addr = '';
      if (lt !== -1 && gt > lt) {
        displayName = item.slice(0, lt).trim().replace(/^["']|["']$/g, '').trim();
        addr = item.slice(lt + 1, gt).trim();
      } else {
        // Strip parenthetical comment like user@example.com (Name)
        var parenMatch = /^([^\s()<>]+@[^\s()<>]+)\s*\(([^)]{0,200})\)$/.exec(item);
        if (parenMatch) {
          addr = parenMatch[1].trim();
          displayName = parenMatch[2].trim();
        } else {
          var emailMatch = /([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253})/.exec(item);
          if (emailMatch) {
            addr = emailMatch[1];
            displayName = item.replace(emailMatch[0], '').replace(/[<>"]/g, '').trim();
          } else {
            displayName = item;
          }
        }
      }

      var atIdx = addr.lastIndexOf('@');
      var localPart = atIdx > 0 ? addr.slice(0, atIdx) : '';
      var domain = atIdx > 0 ? addr.slice(atIdx + 1).toLowerCase().replace(/\.+$/, '') : '';
      results.push({
        displayName: displayName,
        address: addr.toLowerCase(),
        localPart: localPart,
        domain: domain,
        orgDomain: getOrganizationalDomain(domain)
      });
    }
    return results;
  }

  /**
   * Classify an IPv4 or IPv6 address (FR-3.5).
   */
  function classifyIp(ip) {
    if (!ip || typeof ip !== 'string') return 'unknown';
    var clean = ip.trim().replace(/^\[|\]$/g, '').replace(/^IPv6:/i, '');

    // IPv4 check
    var v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
    if (v4) {
      var a = Number(v4[1]), b = Number(v4[2]), c = Number(v4[3]), d = Number(v4[4]);
      if (a > 255 || b > 255 || c > 255 || d > 255) return 'reserved';
      if (a === 127) return 'loopback';
      if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
      if (a === 0 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
          (a === 192 && b === 0 && (c === 0 || c === 2)) ||
          (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
          (a === 203 && b === 0 && c === 113) || a >= 224) {
        return 'reserved';
      }
      return 'public';
    }

    // IPv6 check
    if (clean.indexOf(':') !== -1) {
      var lower = clean.toLowerCase();
      if (lower === '::1' || lower === '0:0:0:0:0:0:0:1') return 'loopback';
      if (lower === '::' || lower === '0:0:0:0:0:0:0:0') return 'reserved';
      if (lower.indexOf('::ffff:') === 0) {
        return classifyIp(lower.slice(7));
      }
      if (/^f[cd][0-9a-f]{2}:/.test(lower)) return 'private'; // Unique local fc00::/7
      if (/^fe[89ab][0-9a-f]:/.test(lower)) return 'reserved'; // Link-local fe80::/10
      if (/^ff[0-9a-f]{2}:/.test(lower) || lower.indexOf('2001:db8:') === 0) return 'reserved';
      return 'public';
    }

    return 'unknown';
  }

  /**
   * Parse RFC 5322 date strings safely into epoch ms (null if invalid).
   */
  function parseEmailDate(dateStr) {
    if (!dateStr || typeof dateStr !== 'string') return null;
    var cleaned = capField(dateStr, 256).replace(/\([^)]{0,100}\)/g, ' ').trim();
    if (!cleaned) return null;
    var ms = Date.parse(cleaned);
    if (!isNaN(ms)) return ms;
    // Try stripping military timezone or trailing comments
    var stripped = cleaned.replace(/\s+[A-Za-z]{2,5}$/, '');
    ms = Date.parse(stripped);
    return isNaN(ms) ? null : ms;
  }

  /**
   * Parse a single Received header into structured hop details (FR-3.2, FR-3.6).
   */
  function parseSingleReceived(rawVal, index) {
    var val = capField(rawVal, 4096);
    var fromHost = '';
    var heloName = '';
    var rdnsName = '';
    var byHost = '';
    var ip = '';
    var protocol = '';
    var timestampStr = '';
    var timestampMs = null;

    // Extract timestamp after last semicolon
    var semiIdx = val.lastIndexOf(';');
    var mainPart = val;
    if (semiIdx !== -1) {
      timestampStr = val.slice(semiIdx + 1).trim();
      timestampMs = parseEmailDate(timestampStr);
      mainPart = val.slice(0, semiIdx);
    }

    // Extract "from <token> (<paren>)"
    var fromMatch = /\bfrom\s+([^\s();]{1,255})(?:\s*\(([^)]{1,300})\))?/i.exec(mainPart);
    if (fromMatch) {
      heloName = fromMatch[1].replace(/^\[|\]$/g, '');
      fromHost = heloName;
      var paren = fromMatch[2] || '';
      if (paren) {
        // Look for rDNS host before [IP] inside parentheses
        var parenHostMatch = /^([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b/.exec(paren.trim());
        if (parenHostMatch) {
          rdnsName = parenHostMatch[1].toLowerCase();
        }
      }
    }

    // Extract "by <host>"
    var byMatch = /\bby\s+([^\s();]{1,255})/i.exec(mainPart);
    if (byMatch) {
      byHost = byMatch[1];
    }

    // Extract protocol "with <proto>"
    var withMatch = /\bwith\s+([A-Za-z0-9/_-]{1,40})/i.exec(mainPart);
    if (withMatch) {
      protocol = withMatch[1];
    }

    // Extract IPv4 or IPv6 address (prefer bracketed IP)
    var ipv6Bracket = /\[(?:IPv6:)?([0-9a-fA-F:]{3,45})\]/i.exec(mainPart);
    var ipv4Bracket = /\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]/.exec(mainPart);
    var ipv4Bare = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/.exec(mainPart);
    if (ipv4Bracket) {
      ip = ipv4Bracket[1];
    } else if (ipv6Bracket && ipv6Bracket[1].indexOf(':') !== -1) {
      ip = ipv6Bracket[1];
    } else if (ipv4Bare) {
      ip = ipv4Bare[1];
    }

    var ipType = ip ? classifyIp(ip) : 'unknown';
    var flags = [];

    // FR-3.6: Check HELO/EHLO vs reverse-DNS mismatch when both are hostnames
    if (heloName && rdnsName &&
        !/^\d{1,3}(\.\d{1,3}){3}$/.test(heloName) &&
        heloName.indexOf(':') === -1) {
      var heloLower = heloName.toLowerCase().replace(/\.+$/, '');
      var rdnsLower = rdnsName.toLowerCase().replace(/\.+$/, '');
      if (heloLower !== rdnsLower &&
          getOrganizationalDomain(heloLower) !== getOrganizationalDomain(rdnsLower)) {
        flags.push('helo_rdns_mismatch');
      }
    }

    return {
      index: index,
      from: fromHost,
      helo: heloName,
      rdns: rdnsName,
      by: byHost,
      ip: ip,
      ipType: ipType,
      protocol: protocol,
      timestamp: timestampStr || null,
      timestampMs: timestampMs,
      delaySec: null,
      flags: flags,
      raw: val
    };
  }

  /**
   * Extract Received headers and order origin-to-destination (bottom to top) (FR-3.1..FR-3.6).
   */
  function parseReceivedChain(headers, delayThresholdSec) {
    var threshold = typeof delayThresholdSec === 'number'
      ? delayThresholdSec
      : (getConfig() ? getConfig().limits.hopDelayThresholdSec : 300);

    var rawReceived = getHeaderValues(headers, 'received');
    if (rawReceived.length === 0) return [];

    // Reverse: bottom-most Received is origin (hop 1), top-most is final recipient MTA
    var ordered = [];
    for (var i = rawReceived.length - 1, idx = 1; i >= 0; i--, idx++) {
      ordered.push(parseSingleReceived(rawReceived[i].decodedValue || rawReceived[i].rawValue, idx));
    }

    for (var h = 0; h < ordered.length; h++) {
      if (h === 0 && (ordered[h].ipType === 'private' || ordered[h].ipType === 'loopback')) {
        ordered[h].flags.push('private_or_loopback_origin');
      }
      if (h > 0 && ordered[h].timestampMs !== null && ordered[h - 1].timestampMs !== null) {
        var deltaSec = Math.round((ordered[h].timestampMs - ordered[h - 1].timestampMs) / 1000);
        ordered[h].delaySec = deltaSec;
        if (deltaSec < -5) {
          ordered[h].flags.push('non_monotonic_timestamp');
        } else if (deltaSec > threshold) {
          ordered[h].flags.push('excessive_delay');
        }
      }
    }

    return ordered;
  }

  /**
   * Parse a single Authentication-Results header (RFC 8601) (FR-4.1, FR-4.5).
   */
  function parseSingleAuthResult(value) {
    var val = capField(value, 8192);
    var res = {
      authservId: '',
      spf: null,
      dkim: null,
      dmarc: null,
      spfDomain: '',
      dkimDomain: '',
      dkimSelector: '',
      dmarcPolicy: '',
      dmarcDisposition: '',
      headerFrom: '',
      raw: val
    };

    var semiParts = val.split(';');
    if (semiParts.length > 0) {
      res.authservId = semiParts[0].trim().split(/\s+/)[0] || '';
    }

    for (var i = 1; i < semiParts.length; i++) {
      var clause = semiParts[i].trim();
      if (!clause) continue;

      var spfMatch = /^spf=(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(clause);
      if (spfMatch) {
        res.spf = spfMatch[1].toLowerCase();
        var mf = /smtp\.mailfrom=([^\s;()]{1,255})/i.exec(clause);
        var heloM = /smtp\.helo=([^\s;()]{1,255})/i.exec(clause);
        if (mf) {
          var at = mf[1].lastIndexOf('@');
          res.spfDomain = (at !== -1 ? mf[1].slice(at + 1) : mf[1]).toLowerCase();
        } else if (heloM) {
          res.spfDomain = heloM[1].toLowerCase();
        }
      }

      var dkimMatch = /^dkim=(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(clause);
      if (dkimMatch) {
        var outcome = dkimMatch[1].toLowerCase();
        // Keep pass if any signature passed, otherwise record latest non-pass
        if (res.dkim === null || outcome === 'pass') {
          res.dkim = outcome;
        }
        var hd = /header\.d=([^\s;()]{1,255})/i.exec(clause);
        var hs = /header\.s=([^\s;()]{1,120})/i.exec(clause);
        if (hd && (outcome === 'pass' || !res.dkimDomain)) res.dkimDomain = hd[1].toLowerCase();
        if (hs && (outcome === 'pass' || !res.dkimSelector)) res.dkimSelector = hs[1];
      }

      var dmarcMatch = /^dmarc=(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b/i.exec(clause);
      if (dmarcMatch) {
        res.dmarc = dmarcMatch[1].toLowerCase();
        if (res.dmarc === 'bestguesspass') res.dmarc = 'none';
        var pMatch = /\bp=([a-zA-Z]{2,20})\b/i.exec(clause);
        var actMatch = /\b(?:action|disp|disposition)=([a-zA-Z]{2,20})\b/i.exec(clause);
        var hfMatch = /header\.from=([^\s;()]{1,255})/i.exec(clause);
        if (pMatch) res.dmarcPolicy = pMatch[1].toLowerCase();
        if (actMatch) res.dmarcDisposition = actMatch[1].toLowerCase();
        if (hfMatch) res.headerFrom = hfMatch[1].toLowerCase();
        // Also check parenthetical comment for p=REJECT / action=quarantine
        if (!res.dmarcPolicy) {
          var parenP = /\(([^)]{1,120})\)/.exec(clause);
          if (parenP) {
            var innerP = /\bp=([a-zA-Z]{2,20})/i.exec(parenP[1]);
            if (innerP) res.dmarcPolicy = innerP[1].toLowerCase();
            var innerD = /\b(?:disp|action)=([a-zA-Z]{2,20})/i.exec(parenP[1]);
            if (innerD) res.dmarcDisposition = innerD[1].toLowerCase();
          }
        }
      }
    }
    return res;
  }

  /**
   * Parse DKIM-Signature tag=value list (FR-4.2).
   */
  function parseDkimSignature(value) {
    var val = capField(value, 8192);
    var tags = {};
    var parts = val.split(';');
    for (var i = 0; i < parts.length; i++) {
      var eq = parts[i].indexOf('=');
      if (eq > 0) {
        var k = parts[i].slice(0, eq).trim().toLowerCase();
        var v = parts[i].slice(eq + 1).trim();
        tags[k] = v;
      }
    }
    return {
      selector: tags.s || '',
      domain: (tags.d || '').toLowerCase(),
      algorithm: tags.a || '',
      signedHeaders: tags.h ? tags.h.split(':').map(function (h) { return h.trim(); }).filter(Boolean) : [],
      identity: tags.i || ''
    };
  }

  /**
   * Parse Authentication-Results, Received-SPF, DKIM-Signature, and ARC headers (FR-4.1..FR-4.8).
   */
  function parseAuthentication(headers, fromDomain, returnPathDomain) {
    var authResultHeaders = getHeaderValues(headers, 'authentication-results');
    var parsedAuthResults = authResultHeaders.map(function (h) {
      return parseSingleAuthResult(h.decodedValue || h.rawValue);
    });

    // FR-4.8: Only treat topmost instance as authoritative
    var primary = parsedAuthResults.length > 0 ? parsedAuthResults[0] : null;

    var spf = primary ? primary.spf : null;
    var dkim = primary ? primary.dkim : null;
    var dmarc = primary ? primary.dmarc : null;
    var spfDomain = primary ? primary.spfDomain : '';
    var dkimDomain = primary ? primary.dkimDomain : '';
    var dkimSelector = primary ? primary.dkimSelector : '';
    var dmarcPolicy = primary ? primary.dmarcPolicy : '';
    var dmarcDisposition = primary ? primary.dmarcDisposition : '';

    // Received-SPF fallback/supplement (FR-4.2)
    var receivedSpfHeaders = getHeaderValues(headers, 'received-spf');
    var receivedSpf = null;
    if (receivedSpfHeaders.length > 0) {
      var spfRaw = receivedSpfHeaders[0].decodedValue || receivedSpfHeaders[0].rawValue;
      var spfStatusMatch = /^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(spfRaw);
      var envFromMatch = /\benvelope-from=([^\s;()]{1,255})/i.exec(spfRaw);
      var clientIpMatch = /\bclient-ip=([^\s;()]{1,64})/i.exec(spfRaw);
      receivedSpf = {
        result: spfStatusMatch ? spfStatusMatch[1].toLowerCase() : 'unknown',
        envelopeFrom: envFromMatch ? envFromMatch[1].toLowerCase() : '',
        clientIp: clientIpMatch ? clientIpMatch[1] : '',
        raw: spfRaw
      };
      if (!spf && receivedSpf.result !== 'unknown') {
        spf = receivedSpf.result;
      }
      if (!spfDomain && receivedSpf.envelopeFrom) {
        var at = receivedSpf.envelopeFrom.lastIndexOf('@');
        spfDomain = at !== -1 ? receivedSpf.envelopeFrom.slice(at + 1) : receivedSpf.envelopeFrom;
      }
    }

    // DKIM-Signature headers (FR-4.2)
    var dkimSigHeaders = getHeaderValues(headers, 'dkim-signature');
    var dkimSignatures = dkimSigHeaders.map(function (h) {
      return parseDkimSignature(h.decodedValue || h.rawValue);
    });
    if (!dkimDomain && dkimSignatures.length > 0) {
      dkimDomain = dkimSignatures[0].domain;
      dkimSelector = dkimSignatures[0].selector;
    }

    // ARC headers (FR-4.6)
    var arcSeals = getHeaderValues(headers, 'arc-seal').map(function (h) {
      var raw = h.decodedValue || h.rawValue;
      var iM = /\bi=(\d+)/i.exec(raw);
      var cvM = /\bcv=(pass|fail|none)/i.exec(raw);
      var dM = /\bd=([^\s;]{1,255})/i.exec(raw);
      return {
        instance: iM ? Number(iM[1]) : null,
        cv: cvM ? cvM[1].toLowerCase() : 'unknown',
        domain: dM ? dM[1].toLowerCase() : ''
      };
    });
    var arcStatus = null;
    if (arcSeals.length > 0) {
      arcSeals.sort(function (a, b) { return (b.instance || 0) - (a.instance || 0); });
      arcStatus = arcSeals[0].cv;
    }

    // Alignment checks (FR-4.3, FR-4.4)
    var fromOrg = getOrganizationalDomain(fromDomain);
    var effectiveSpfDomain = spfDomain || returnPathDomain || '';
    var spfAligned = null;
    if (fromOrg && effectiveSpfDomain) {
      spfAligned = getOrganizationalDomain(effectiveSpfDomain) === fromOrg;
    }

    var dkimAligned = null;
    if (fromOrg && dkimDomain) {
      dkimAligned = getOrganizationalDomain(dkimDomain) === fromOrg;
    } else if (fromOrg && dkimSignatures.length > 0) {
      dkimAligned = dkimSignatures.some(function (sig) {
        return sig.domain && getOrganizationalDomain(sig.domain) === fromOrg;
      });
    }

    return {
      present: Boolean(primary || receivedSpf || dkimSignatures.length > 0 || arcSeals.length > 0),
      hasAuthResultsHeader: authResultHeaders.length > 0,
      authResultsCount: authResultHeaders.length,
      multipleAuthResultsWarning: authResultHeaders.length > 1,
      spf: spf || 'none',
      dkim: dkim || (dkimSignatures.length > 0 ? 'present_unverified' : 'none'),
      dmarc: dmarc || 'none',
      arc: arcStatus,
      arcSeals: arcSeals,
      spfDomain: effectiveSpfDomain,
      dkimDomain: dkimDomain,
      dkimSelector: dkimSelector,
      dmarcPolicy: dmarcPolicy,
      dmarcDisposition: dmarcDisposition,
      receivedSpf: receivedSpf,
      dkimSignatures: dkimSignatures,
      allAuthResults: parsedAuthResults,
      alignment: {
        spf: spfAligned === true ? 'aligned' : (spfAligned === false ? 'misaligned' : 'unknown'),
        dkim: dkimAligned === true ? 'aligned' : (dkimAligned === false ? 'misaligned' : 'unknown')
      }
    };
  }

  /**
   * Build the structured header summary and header validation metadata (FR-2.3, FR-2.5, FR-2.6).
   */
  function buildHeaderSummary(headers, hops) {
    function valOf(name) {
      var h = getFirstHeader(headers, name);
      return h ? h.decodedValue : '';
    }

    var fromRaw = valOf('from');
    var toRaw = valOf('to');
    var ccRaw = valOf('cc');
    var subject = valOf('subject');
    var dateRaw = valOf('date');
    var messageId = valOf('message-id');
    var replyToRaw = valOf('reply-to');
    var returnPathRaw = valOf('return-path');
    var senderRaw = valOf('sender');
    var xMailer = valOf('x-mailer') || valOf('user-agent');

    var fromList = parseAddressList(fromRaw);
    var toList = parseAddressList(toRaw);
    var ccList = parseAddressList(ccRaw);
    var replyToList = parseAddressList(replyToRaw);
    var returnPathList = parseAddressList(returnPathRaw);
    var senderList = parseAddressList(senderRaw);

    var dateMs = parseEmailDate(dateRaw);
    var missingMandatory = [];
    var malformedMandatory = [];

    if (!fromRaw) missingMandatory.push('From');
    else if (fromList.length === 0 || !fromList[0].domain) malformedMandatory.push('From');

    if (!dateRaw) missingMandatory.push('Date');
    else if (dateMs === null) malformedMandatory.push('Date');

    if (!messageId) missingMandatory.push('Message-ID');
    else if (!/^<[^<>\s]+@[^<>\s]+>$/.test(messageId.trim()) && messageId.indexOf('@') === -1) {
      malformedMandatory.push('Message-ID');
    }

    // FR-2.6: Compare Date header against Received timestamps (or current time if no hops)
    var dateAnomaly = null;
    if (dateMs !== null) {
      var limits = getConfig() ? getConfig().limits : { futureDateGraceSec: 900, oldDateThresholdSec: 2592000 };
      var refMs = null;
      for (var i = 0; i < hops.length; i++) {
        if (hops[i].timestampMs !== null) {
          refMs = hops[i].timestampMs;
          break;
        }
      }
      var nowMs = Date.now();
      var compareFutureMs = refMs !== null ? Math.max(refMs, nowMs) : nowMs;
      if (dateMs - compareFutureMs > limits.futureDateGraceSec * 1000) {
        dateAnomaly = 'future';
      } else if (refMs !== null && (refMs - dateMs) > limits.oldDateThresholdSec * 1000) {
        dateAnomaly = 'implausibly_old';
      }
    }

    return {
      from: fromRaw,
      to: toRaw,
      cc: ccRaw,
      subject: subject,
      date: dateRaw,
      dateMs: dateMs,
      messageId: messageId,
      replyTo: replyToRaw,
      returnPath: returnPathRaw,
      sender: senderRaw,
      xMailer: xMailer,
      addresses: {
        from: fromList,
        to: toList,
        cc: ccList,
        replyTo: replyToList,
        returnPath: returnPathList,
        sender: senderList
      },
      missingMandatory: missingMandatory,
      malformedMandatory: malformedMandatory,
      dateAnomaly: dateAnomaly
    };
  }

  NS.HeaderParser = {
    getOrganizationalDomain: getOrganizationalDomain,
    splitHeaderAndBody: splitHeaderAndBody,
    parseHeaders: parseHeaders,
    getHeaderValues: getHeaderValues,
    getFirstHeader: getFirstHeader,
    parseAddressList: parseAddressList,
    classifyIp: classifyIp,
    parseEmailDate: parseEmailDate,
    parseReceivedChain: parseReceivedChain,
    parseAuthentication: parseAuthentication,
    buildHeaderSummary: buildHeaderSummary
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
