(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  var rules = [];

  function registerRule(ruleDef) {
    if (!ruleDef || !ruleDef.id || typeof ruleDef.evaluate !== 'function') {
      throw new Error('Invalid rule definition');
    }
    // Replace if already registered (idempotent reload)
    for (var i = 0; i < rules.length; i++) {
      if (rules[i].id === ruleDef.id) {
        rules[i] = ruleDef;
        return;
      }
    }
    rules.push(ruleDef);
  }

  function getRules() {
    return rules.slice();
  }

  function makeFinding(config, ruleId, overrides) {
    var meta = (config && config.rules && config.rules[ruleId]) || {};
    var o = overrides || {};
    return {
      ruleId: ruleId,
      severity: o.severity || meta.severity || 'Low',
      title: o.title || meta.name || ruleId,
      explanation: o.explanation || '',
      action: o.action || 'Review this indicator carefully before trusting the message.',
      weight: typeof o.weight === 'number' ? o.weight : (typeof meta.weight === 'number' ? meta.weight : 0),
      technicalDetail: o.technicalDetail || ''
    };
  }

  // Confusable Unicode characters mapped to Latin skeleton (FR-5.4)
  var HOMOGLYPH_MAP = {
    // Cyrillic
    '\u0430': 'a', '\u0410': 'a', // а, А
    '\u0432': 'b', '\u0412': 'b', // в, В
    '\u0435': 'e', '\u0415': 'e', // е, Е
    '\u0451': 'e', '\u0401': 'e', // ё, Ё
    '\u0454': 'e', '\u0404': 'e', // є
    '\u0437': '3', '\u0417': '3', // з
    '\u0456': 'i', '\u0406': 'i', // і, І
    '\u0457': 'i', '\u0407': 'i', // ї
    '\u0458': 'j', '\u0408': 'j', // ј
    '\u043a': 'k', '\u041a': 'k', // к, К
    '\u043c': 'm', '\u041c': 'm', // м, М
    '\u043d': 'h', '\u041d': 'h', // н, Н
    '\u043e': 'o', '\u041e': 'o', // о, О
    '\u0440': 'p', '\u0420': 'p', // р, Р
    '\u0441': 'c', '\u0421': 'c', // с, С
    '\u0442': 't', '\u0422': 't', // т, Т
    '\u0443': 'y', '\u0423': 'y', // у, У
    '\u0445': 'x', '\u0425': 'x', // х, Х
    '\u0455': 's', '\u0405': 's', // ѕ, Ѕ
    '\u04bb': 'h', '\u04ba': 'h', // һ
    '\u0501': 'd', '\u051b': 'q', '\u051d': 'w',
    // Greek
    '\u03b1': 'a', '\u0391': 'a', // α, Α
    '\u03b2': 'b', '\u0392': 'b', // β, Β
    '\u03b5': 'e', '\u0395': 'e', // ε, Ε
    '\u03b6': 'z', '\u0396': 'z', // ζ, Ζ
    '\u03b7': 'n', '\u0397': 'h', // η, Η
    '\u03b9': 'i', '\u0399': 'i', // ι, Ι
    '\u03ba': 'k', '\u039a': 'k', // κ, Κ
    '\u03bc': 'm', '\u039c': 'm', // μ, Μ
    '\u03bd': 'v', '\u039d': 'n', // ν, Ν
    '\u03bf': 'o', '\u039f': 'o', // ο, Ο
    '\u03c1': 'p', '\u03a1': 'p', // ρ, Ρ
    '\u03c2': 'c', '\u03c3': 'o',
    '\u03c4': 't', '\u03a4': 't', // τ, Τ
    '\u03c5': 'u', '\u03a5': 'y', // υ, Υ
    '\u03c7': 'x', '\u03a7': 'x', // χ, Χ
    // Latin lookalikes / Turkish dotless i / diacritic-like
    '\u0131': 'i', // ı
    '\u0261': 'g', // ɡ
    '\u01c3': '!',
    '\u0251': 'a',
    '\u04cf': 'l',
    '\u2010': '-', '\u2011': '-', '\u2212': '-'
  };

  function getScriptName(cp) {
    if ((cp >= 0x0041 && cp <= 0x005a) || (cp >= 0x0061 && cp <= 0x007a)) return 'Latin';
    if ((cp >= 0x00c0 && cp <= 0x024f) || (cp >= 0x1e00 && cp <= 0x1eff)) return 'Latin';
    if (cp >= 0x0370 && cp <= 0x03ff) return 'Greek';
    if (cp >= 0x0400 && cp <= 0x052f) return 'Cyrillic';
    if (cp >= 0x0590 && cp <= 0x05ff) return 'Hebrew';
    if (cp >= 0x0600 && cp <= 0x06ff) return 'Arabic';
    if (cp >= 0x4e00 && cp <= 0x9fff) return 'Han';
    return 'Other';
  }

  /**
   * Inspect a domain (ASCII or punycode) for punycode, mixed-script, and homoglyphs (FR-5.4).
   */
  function analyzeDomainScripts(domain) {
    var Encoding = NS.Encoding;
    var raw = (domain || '').toLowerCase().trim().replace(/\.+$/, '');
    if (!raw) return { hasPunycode: false, decoded: '', mixedScript: false, homoglyphs: [], skeleton: '' };

    var hasPunycode = /(^|\.)xn--/i.test(raw);
    var decoded = hasPunycode ? Encoding.decodePunycodeDomain(raw) : raw;

    var scripts = {};
    var homoglyphs = [];
    var skeleton = '';
    var chars = Array.from(decoded);

    for (var i = 0; i < chars.length; i++) {
      var ch = chars[i];
      var cp = ch.codePointAt(0);
      if (HOMOGLYPH_MAP[ch]) {
        homoglyphs.push({ char: ch, codePoint: 'U+' + cp.toString(16).toUpperCase(), looksLike: HOMOGLYPH_MAP[ch] });
        skeleton += HOMOGLYPH_MAP[ch];
      } else {
        skeleton += ch;
      }
      if ((cp >= 0x0041 && cp <= 0x024f) || cp > 0x024f) {
        var sc = getScriptName(cp);
        if (sc !== 'Other') scripts[sc] = true;
      }
    }

    var scriptList = Object.keys(scripts);
    var mixedScript = scriptList.length > 1;
    var nonLatinScript = scriptList.some(function (s) { return s !== 'Latin'; });

    return {
      raw: raw,
      decoded: decoded,
      hasPunycode: hasPunycode,
      mixedScript: mixedScript,
      nonLatinScript: nonLatinScript,
      scripts: scriptList,
      homoglyphs: homoglyphs,
      skeleton: skeleton
    };
  }

  /**
   * Damerau-Levenshtein edit distance for look-alike domain checks (FR-5.3).
   */
  function editDistance(a, b) {
    if (a === b) return 0;
    var al = a.length;
    var bl = b.length;
    if (al === 0) return bl;
    if (bl === 0) return al;
    if (Math.abs(al - bl) > 4) return Math.abs(al - bl);

    var d = [];
    for (var i = 0; i <= al; i++) {
      d[i] = [i];
    }
    for (var j = 0; j <= bl; j++) {
      d[0][j] = j;
    }
    for (var r = 1; r <= al; r++) {
      for (var c = 1; c <= bl; c++) {
        var cost = a[r - 1] === b[c - 1] ? 0 : 1;
        d[r][c] = Math.min(
          d[r - 1][c] + 1,
          d[r][c - 1] + 1,
          d[r - 1][c - 1] + cost
        );
        if (r > 1 && c > 1 && a[r - 1] === b[c - 2] && a[r - 2] === b[c - 1]) {
          d[r][c] = Math.min(d[r][c], d[r - 2][c - 2] + cost);
        }
      }
    }
    return d[al][bl];
  }

  function normalizeLeetLookalike(str) {
    return (str || '')
      .toLowerCase()
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w')
      .replace(/cl/g, 'd')
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/8/g, 'b');
  }

  /**
   * Check whether a domain impersonates any protected brand via look-alike,
   * character substitution, or brand+affix patterns (FR-5.3).
   */
  function detectLookalikeDomain(domain, config) {
    var HeaderParser = NS.HeaderParser;
    var d = (domain || '').toLowerCase().trim().replace(/\.+$/, '');
    if (!d || d.indexOf('.') === -1) return null;

    var brands = (config && config.protectedBrands) || [];
    var orgDomain = HeaderParser.getOrganizationalDomain(d);
    var scriptInfo = analyzeDomainScripts(d);
    var skeletonOrg = HeaderParser.getOrganizationalDomain(scriptInfo.skeleton);
    var labels = orgDomain.split('.');
    var sld = labels[0] || '';
    var normSld = normalizeLeetLookalike(sld);
    var skeletonSld = (skeletonOrg.split('.')[0] || '');
    var normSkeletonSld = normalizeLeetLookalike(skeletonSld);

    for (var i = 0; i < brands.length; i++) {
      var entry = brands[i];
      // Skip if domain IS one of the brand's official domains or subdomain thereof
      var isOfficial = entry.domains.some(function (official) {
        return d === official || (d.length > official.length && d.slice(-(official.length + 1)) === '.' + official);
      });
      if (isOfficial) return null;

      for (var j = 0; j < entry.domains.length; j++) {
        var official = entry.domains[j];
        var officialSld = official.split('.')[0];
        if (officialSld.length < 3) continue;

        // 1. Homoglyph skeleton matches official domain exactly
        if (skeletonOrg === official) {
          return {
            brand: entry.brand,
            officialDomain: official,
            reason: 'Homoglyph characters visually imitate "' + official + '"'
          };
        }

        // 2. Character substitution match (e.g. paypa1.com, rnlcrosoft.com, g00gle.com)
        if (normSld === officialSld || normSkeletonSld === officialSld) {
          return {
            brand: entry.brand,
            officialDomain: official,
            reason: 'Character substitution mimics "' + officialSld + '" (' + official + ')'
          };
        }

        // 3. Edit distance <= 1 (or <= 2 for brands >= 7 chars) on SLD
        var maxDist = officialSld.length >= 7 ? 2 : 1;
        var dist = editDistance(sld, officialSld);
        var normDist = editDistance(normSld, officialSld);
        if ((dist > 0 && dist <= maxDist) || (normDist > 0 && normDist <= maxDist)) {
          return {
            brand: entry.brand,
            officialDomain: official,
            reason: 'Domain "' + orgDomain + '" is within edit distance ' + Math.min(dist, normDist) + ' of "' + official + '"'
          };
        }

        // 4. Brand name embedded with hyphen/affix in registrable SLD (e.g. paypal-verify.com, login-microsoft.net)
        if (entry.brand.length >= 4 && sld !== officialSld &&
            (sld.indexOf(entry.brand + '-') !== -1 ||
             sld.indexOf('-' + entry.brand) !== -1 ||
             (sld.indexOf(entry.brand) !== -1 && /(secure|verify|login|signin|auth|account|support|update|billing|alert|help|portal)/.test(sld)))) {
          return {
            brand: entry.brand,
            officialDomain: official,
            reason: 'Domain "' + orgDomain + '" combines brand "' + entry.brand + '" with deceptive keywords'
          };
        }
      }
    }
    return null;
  }

  /**
   * Defang URL or domain/IP safely for display and IOC export (FR-6.7, FR-10.3).
   */
  function defangUrl(url) {
    if (!url || typeof url !== 'string') return '';
    return url
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/^ftp:\/\//i, 'fxp://')
      .replace(/^([a-z]+:\/\/[^/]+)/i, function (_m, prefix) {
        return prefix.replace(/\./g, '[.]').replace(/@/g, '[@]');
      });
  }

  function defangHost(host) {
    if (!host) return '';
    return host.replace(/\./g, '[.]');
  }

  NS.RuleEngine = {
    registerRule: registerRule,
    getRules: getRules,
    makeFinding: makeFinding,
    analyzeDomainScripts: analyzeDomainScripts,
    detectLookalikeDomain: detectLookalikeDomain,
    editDistance: editDistance,
    normalizeLeetLookalike: normalizeLeetLookalike,
    defangUrl: defangUrl,
    defangHost: defangHost
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
