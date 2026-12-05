(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  function getEncoding() { return NS.Encoding; }
  function getHeaderParser() { return NS.HeaderParser; }
  function getConfig() { return NS.CONFIG; }

  /**
   * Parse header parameters like `text/html; charset="utf-8"; boundary="abc"`
   * or Content-Disposition `attachment; filename*=UTF-8''invoice.pdf`.
   */
  function parseHeaderParams(headerValue) {
    var Encoding = getEncoding();
    var val = headerValue || '';
    var parts = [];
    var buf = '';
    var inQuotes = false;

    for (var i = 0; i < val.length; i++) {
      var ch = val[i];
      if (ch === '\\' && inQuotes && i + 1 < val.length) {
        buf += ch + val[i + 1];
        i++;
        continue;
      }
      if (ch === '"') {
        inQuotes = !inQuotes;
        buf += ch;
      } else if (!inQuotes && ch === ';') {
        parts.push(buf.trim());
        buf = '';
      } else {
        buf += ch;
      }
    }
    if (buf.trim()) parts.push(buf.trim());

    var mainValue = (parts[0] || '').toLowerCase();
    var params = {};
    var continuations = {};

    for (var p = 1; p < parts.length; p++) {
      var eq = parts[p].indexOf('=');
      if (eq <= 0) continue;
      var k = parts[p].slice(0, eq).trim().toLowerCase();
      var v = parts[p].slice(eq + 1).trim();
      if (v.length >= 2 && v[0] === '"' && v[v.length - 1] === '"') {
        v = v.slice(1, -1).replace(/\\(.)/g, '$1');
      }

      // Handle RFC 2231 continuations: filename*0*=utf-8''..., filename*1*=...
      var contMatch = /^([a-z0-9_-]+)\*(\d+)(\*?)$/.exec(k);
      if (contMatch) {
        var base = contMatch[1];
        var idx = Number(contMatch[2]);
        var isExt = contMatch[3] === '*';
        continuations[base] = continuations[base] || [];
        continuations[base].push({ idx: idx, value: v, isExt: isExt });
      } else if (k.slice(-1) === '*') {
        var baseKey = k.slice(0, -1);
        params[baseKey] = Encoding.decodeRfc2231Value(v);
      } else {
        params[k] = Encoding.decodeRfc2047(v);
      }
    }

    // Merge RFC 2231 continuations
    var contKeys = Object.keys(continuations);
    for (var c = 0; c < contKeys.length; c++) {
      var ck = contKeys[c];
      var arr = continuations[ck].sort(function (a, b) { return a.idx - b.idx; });
      var joined = arr.map(function (item) { return item.value; }).join('');
      if (arr[0] && arr[0].isExt) {
        params[ck] = Encoding.decodeRfc2231Value(joined);
      } else {
        params[ck] = Encoding.decodeRfc2047(joined);
      }
    }

    return { mainValue: mainValue, params: params };
  }

  /**
   * Convert a string into raw Latin-1 / UTF-8 bytes for transfer decoding.
   */
  function stringToRawBytes(str) {
    var out = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) {
      out[i] = str.charCodeAt(i) & 0xff;
    }
    return out;
  }

  function decodePartPayload(rawBody, cte, charset, isText) {
    var Encoding = getEncoding();
    var enc = (cte || '7bit').trim().toLowerCase();
    var bytes;

    if (enc === 'base64') {
      bytes = Encoding.decodeBase64ToBytes(rawBody);
    } else if (enc === 'quoted-printable') {
      bytes = Encoding.decodeQuotedPrintableToBytes(rawBody, false);
    } else if (isText) {
      // Preserve Unicode if pasted text already contains decoded UTF-16 chars
      var hasNonLatin1 = false;
      for (var i = 0; i < rawBody.length; i++) {
        if (rawBody.charCodeAt(i) > 255) {
          hasNonLatin1 = true;
          break;
        }
      }
      if (hasNonLatin1) {
        bytes = new TextEncoder().encode(rawBody);
        return { bytes: bytes, text: rawBody };
      }
      bytes = stringToRawBytes(rawBody);
    } else {
      bytes = stringToRawBytes(rawBody);
    }

    var text = isText ? Encoding.decodeBytes(bytes, charset || 'utf-8') : '';
    return { bytes: bytes, text: text };
  }

  /**
   * Split a MIME multipart body on --boundary markers safely without catastrophic regexes.
   */
  function splitMultipartBody(body, boundary) {
    if (!boundary) return [];
    var delim = '--' + boundary;
    var lines = body.split('\n');
    var parts = [];
    var currentLines = null;

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line.indexOf(delim) === 0) {
        var remainder = line.slice(delim.length).trim();
        if (remainder === '--') {
          if (currentLines !== null) {
            parts.push(currentLines.join('\n'));
            currentLines = null;
          }
          break;
        }
        if (remainder === '') {
          if (currentLines !== null) {
            parts.push(currentLines.join('\n'));
          }
          currentLines = [];
          continue;
        }
      }
      if (currentLines !== null) {
        currentLines.push(line);
      }
    }
    if (currentLines !== null && currentLines.length > 0) {
      parts.push(currentLines.join('\n'));
    }
    return parts;
  }

  /**
   * Recursively parse MIME entities into textParts, htmlParts, and attachments.
   */
  async function parseMimeEntity(headers, bodyText, ctx, depth) {
    var HeaderParser = getHeaderParser();
    var Encoding = getEncoding();
    var maxDepth = 12;
    if (depth > maxDepth) {
      ctx.warnings.push('Exceeded maximum MIME nesting depth (' + maxDepth + '); nested part skipped.');
      return;
    }

    var ctHeader = HeaderParser.getFirstHeader(headers, 'content-type');
    var cdHeader = HeaderParser.getFirstHeader(headers, 'content-disposition');
    var cteHeader = HeaderParser.getFirstHeader(headers, 'content-transfer-encoding');
    var cidHeader = HeaderParser.getFirstHeader(headers, 'content-id');

    var ctParsed = ctHeader ? parseHeaderParams(ctHeader.decodedValue) : { mainValue: 'text/plain', params: {} };
    var cdParsed = cdHeader ? parseHeaderParams(cdHeader.decodedValue) : { mainValue: '', params: {} };
    var contentType = ctParsed.mainValue || 'text/plain';
    var charset = ctParsed.params.charset || 'utf-8';
    var cte = cteHeader ? cteHeader.decodedValue : '7bit';

    if (contentType.indexOf('multipart/') === 0 && ctParsed.params.boundary) {
      var rawSubParts = splitMultipartBody(bodyText, ctParsed.params.boundary);
      if (rawSubParts.length === 0) {
        ctx.warnings.push('Multipart boundary "' + ctParsed.params.boundary + '" produced no subparts.');
      }
      for (var i = 0; i < rawSubParts.length; i++) {
        var split = HeaderParser.splitHeaderAndBody(rawSubParts[i]);
        var subHdrResult = HeaderParser.parseHeaders(split.headerText);
        if (subHdrResult.warnings.length) {
          ctx.warnings = ctx.warnings.concat(subHdrResult.warnings);
        }
        await parseMimeEntity(subHdrResult.headers, split.bodyText, ctx, depth + 1);
      }
      return;
    }

    var filename = cdParsed.params.filename || ctParsed.params.name || '';
    var isAttachment = cdParsed.mainValue === 'attachment' ||
      Boolean(filename) ||
      (contentType.indexOf('text/') !== 0 && contentType.indexOf('multipart/') !== 0);

    var isTextLike = contentType === 'text/plain' || contentType === 'text/html';
    var decoded = decodePartPayload(bodyText, cte, charset, isTextLike && !isAttachment);

    if (isAttachment && (filename || contentType !== 'text/plain')) {
      var hash = await Encoding.sha256Hex(decoded.bytes);
      ctx.attachments.push({
        filename: filename || ('unnamed.' + (contentType.split('/')[1] || 'bin').replace(/[^a-z0-9]/gi, '')),
        type: contentType,
        disposition: cdParsed.mainValue || 'inline',
        contentId: cidHeader ? cidHeader.decodedValue.replace(/^<|>$/g, '') : '',
        size: decoded.bytes.length,
        sha256: hash,
        flags: []
      });
      // If an HTML file is attached, still extract URLs/scripts from it for threat visibility without executing
      if (contentType === 'text/html' && decoded.bytes.length > 0) {
        var attHtml = Encoding.decodeBytes(decoded.bytes, charset);
        ctx.attachmentHtmlForScan.push({ filename: filename, html: attHtml });
      }
      return;
    }

    if (contentType === 'text/html') {
      ctx.htmlParts.push(decoded.text);
    } else if (contentType === 'text/plain' || contentType === 'text/rfc822-headers') {
      ctx.textParts.push(decoded.text);
    } else if (contentType === 'message/rfc822') {
      var nestedSplit = HeaderParser.splitHeaderAndBody(Encoding.decodeBytes(decoded.bytes, 'utf-8'));
      var nestedHdrs = HeaderParser.parseHeaders(nestedSplit.headerText);
      await parseMimeEntity(nestedHdrs.headers, nestedSplit.bodyText, ctx, depth + 1);
    } else {
      ctx.textParts.push(decoded.text || '');
    }
  }

  /**
   * Extract URLs from plain text using ReDoS-safe pattern (NFR-S6).
   */
  function extractUrlsFromText(text, sourceLabel) {
    if (!text || typeof text !== 'string') return [];
    var cap = getConfig() ? getConfig().limits.maxBodyScanChars : 512000;
    var slice = text.length > cap ? text.slice(0, cap) : text;
    var urlRegex = /\b(https?:\/\/[^\s<>"'()[\]{}]{1,2000})/gi;
    var found = [];
    var m;
    while ((m = urlRegex.exec(slice)) !== null) {
      var clean = m[1].replace(/[.,;:!?)]+$/, '');
      found.push({
        original: clean,
        visibleText: '',
        source: sourceLabel || 'text'
      });
      if (found.length >= 500) break;
    }
    return found;
  }

  function normalizeCssColor(colorStr) {
    if (!colorStr) return '';
    var c = colorStr.trim().toLowerCase();
    var named = {
      white: '#ffffff',
      black: '#000000',
      red: '#ff0000',
      transparent: 'transparent'
    };
    if (named[c]) return named[c];
    if (/^#[0-9a-f]{3}$/.test(c)) {
      return '#' + c[1] + c[1] + c[2] + c[2] + c[3] + c[3];
    }
    var rgb = /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})/.exec(c);
    if (rgb) {
      var hex = function (n) { return ('0' + Math.min(255, Number(n)).toString(16)).slice(-2); };
      return '#' + hex(rgb[1]) + hex(rgb[2]) + hex(rgb[3]);
    }
    return c;
  }

  /**
   * Inertly parse HTML using browser DOMParser (SI-1, NFR-S2).
   * Never attaches parsed DOM to live document; extracts links, forms, scripts,
   * remote images/tracking pixels, hidden text, and clean visible text.
   */
  function extractHtmlWithDomParser(html) {
    var result = {
      urls: [],
      forms: [],
      scripts: [],
      remoteImages: [],
      trackingPixels: [],
      hiddenTextExcerpts: [],
      visibleText: ''
    };
    if (!html || typeof html !== 'string') return result;
    var cap = getConfig() ? getConfig().limits.maxBodyScanChars : 512000;
    var safeSlice = html.length > cap ? html.slice(0, cap) : html;

    if (typeof DOMParser === 'undefined') {
      return extractHtmlFallback(safeSlice);
    }

    // Neutralize inline style attribute names before DOMParser so strict CSP style-src 'self' logs zero warnings
    var inertSlice = safeSlice.replace(/(<[^<>]{1,1000}\s)style(\s*=)/gi, '$1data-pg-style$2');
    var doc = new DOMParser().parseFromString(inertSlice, 'text/html');
    if (!doc || !doc.documentElement) return result;

    // 1. Anchors (<a href>)
    var anchors = doc.querySelectorAll('a[href]');
    for (var i = 0; i < anchors.length && i < 500; i++) {
      var a = anchors[i];
      var href = (a.getAttribute('href') || '').trim();
      var vis = (a.textContent || '').replace(/\s+/g, ' ').trim();
      if (href) {
        result.urls.push({
          original: href,
          visibleText: vis,
          source: 'html-href'
        });
      }
    }

    // 2. Forms & action attributes (FR-6.1, FR-8.5)
    var forms = doc.querySelectorAll('form');
    for (var f = 0; f < forms.length && f < 50; f++) {
      var form = forms[f];
      var action = (form.getAttribute('action') || '').trim();
      var method = (form.getAttribute('method') || 'GET').toUpperCase();
      result.forms.push({
        action: action || '(self / empty action)',
        method: method,
        excerpt: (form.outerHTML || '').slice(0, 180)
      });
      if (action && /^https?:\/\//i.test(action)) {
        result.urls.push({ original: action, visibleText: '[form action]', source: 'html-form-action' });
      }
    }

    // 3. Scripts & inline event handlers / javascript: URIs (FR-8.5)
    var scripts = doc.querySelectorAll('script');
    for (var s = 0; s < scripts.length && s < 50; s++) {
      var sc = scripts[s];
      var scSrc = sc.getAttribute('src') || '';
      if (scSrc && /^https?:\/\//i.test(scSrc)) {
        result.urls.push({ original: scSrc, visibleText: '[script src]', source: 'html-script-src' });
      }
      result.scripts.push({
        type: 'script-tag',
        excerpt: scSrc ? '<script src="' + scSrc.slice(0, 100) + '">' : '<script>' + (sc.textContent || '').trim().slice(0, 120)
      });
    }

    var allEls = doc.querySelectorAll('*');
    for (var e = 0; e < allEls.length && e < 4000; e++) {
      var el = allEls[e];
      var attrs = el.attributes;
      for (var at = 0; at < attrs.length; at++) {
        var attrName = attrs[at].name.toLowerCase();
        var attrVal = attrs[at].value || '';
        if (attrName.indexOf('on') === 0 && attrName.length > 2) {
          result.scripts.push({
            type: 'inline-handler',
            excerpt: '<' + el.tagName.toLowerCase() + ' ' + attrName + '="' + attrVal.slice(0, 80) + '">'
          });
        } else if ((attrName === 'href' || attrName === 'src' || attrName === 'action') &&
                   /^\s*javascript:/i.test(attrVal)) {
          result.scripts.push({
            type: 'javascript-uri',
            excerpt: attrName + '="' + attrVal.slice(0, 100) + '"'
          });
        }
      }

      // 4. Hidden text detection (FR-8.4)
      var styleAttr = (el.getAttribute('data-pg-style') || el.getAttribute('style') || '').toLowerCase();
      if (styleAttr) {
        var txt = (el.textContent || '').replace(/\s+/g, ' ').trim();
        if (txt.length >= 3) {
          var isHiddenDisplay = /display\s*:\s*none/i.test(styleAttr) ||
            /visibility\s*:\s*hidden/i.test(styleAttr) ||
            /opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)/i.test(styleAttr);
          var fontMatch = /font-size\s*:\s*(\d+(?:\.\d+)?)\s*(px|pt|em|rem)?/i.exec(styleAttr);
          var isTinyFont = fontMatch && parseFloat(fontMatch[1]) <= 2;

          var fgMatch = /(?:^|;|\s)color\s*:\s*([^;]+)/i.exec(styleAttr);
          var bgMatch = /background(?:-color)?\s*:\s*([^;]+)/i.exec(styleAttr);
          var sameColor = fgMatch && bgMatch &&
            normalizeCssColor(fgMatch[1]) === normalizeCssColor(bgMatch[1]) &&
            normalizeCssColor(fgMatch[1]) !== '';

          if ((isHiddenDisplay || isTinyFont || sameColor) && result.hiddenTextExcerpts.length < 10) {
            var reason = isHiddenDisplay ? 'hidden CSS' : (isTinyFont ? 'tiny font-size' : 'same foreground/background color');
            result.hiddenTextExcerpts.push({
              reason: reason,
              excerpt: txt.slice(0, 140)
            });
          }
        }
      }
    }

    // 5. Images & 1x1 tracking pixels (FR-6.1, FR-8.6)
    var imgs = doc.querySelectorAll('img[src]');
    for (var im = 0; im < imgs.length && im < 200; im++) {
      var img = imgs[im];
      var src = (img.getAttribute('src') || '').trim();
      if (/^https?:\/\//i.test(src)) {
        result.urls.push({ original: src, visibleText: '[img src]', source: 'html-img-src' });
        var wAttr = img.getAttribute('width');
        var hAttr = img.getAttribute('height');
        var imgStyle = (img.getAttribute('data-pg-style') || img.getAttribute('style') || '').toLowerCase();
        var isPixel = (wAttr !== null && Number(wAttr) <= 1 && hAttr !== null && Number(hAttr) <= 1) ||
          (/width\s*:\s*1px/i.test(imgStyle) && /height\s*:\s*1px/i.test(imgStyle));
        result.remoteImages.push({ src: src, isTrackingPixel: isPixel });
        if (isPixel) {
          result.trackingPixels.push(src);
        }
      }
    }

    // Remove <script> and <style> before extracting visible text
    var toStrip = doc.querySelectorAll('script, style');
    for (var st = 0; st < toStrip.length; st++) {
      if (toStrip[st].parentNode) toStrip[st].parentNode.removeChild(toStrip[st]);
    }
    result.visibleText = (doc.body ? doc.body.textContent : doc.documentElement.textContent || '')
      .replace(/[ \t]+/g, ' ')
      .replace(/\n{3,}/g, '\n\n')
      .trim();

    return result;
  }

  /**
   * Inert string-based HTML fallback for Web Worker contexts where DOMParser is unavailable.
   */
  function extractHtmlFallback(html) {
    var result = {
      urls: [],
      forms: [],
      scripts: [],
      remoteImages: [],
      trackingPixels: [],
      hiddenTextExcerpts: [],
      visibleText: ''
    };
    var aRe = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]{1,2000})"|'([^']{1,2000})')[^>]*>([\s\S]{0,500}?)<\/a>/gi;
    var m;
    while ((m = aRe.exec(html)) !== null && result.urls.length < 500) {
      var href = (m[1] || m[2] || '').trim();
      var vis = (m[3] || '').replace(/<[^>]{0,200}>/g, '').replace(/\s+/g, ' ').trim();
      if (href) result.urls.push({ original: href, visibleText: vis, source: 'html-href' });
    }
    var formRe = /<form\b([^>]*)>/gi;
    while ((m = formRe.exec(html)) !== null && result.forms.length < 50) {
      var actM = /\baction\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(m[1]);
      var act = actM ? (actM[1] || actM[2] || '') : '';
      result.forms.push({ action: act || '(self / empty action)', method: 'POST', excerpt: m[0].slice(0, 180) });
      if (act && /^https?:\/\//i.test(act)) {
        result.urls.push({ original: act, visibleText: '[form action]', source: 'html-form-action' });
      }
    }
    var scriptRe = /<script\b[^>]*>([\s\S]{0,300}?)/gi;
    while ((m = scriptRe.exec(html)) !== null && result.scripts.length < 50) {
      result.scripts.push({ type: 'script-tag', excerpt: m[0].slice(0, 140) });
    }
    var imgRe = /<img\b([^>]*)>/gi;
    while ((m = imgRe.exec(html)) !== null && result.remoteImages.length < 200) {
      var srcM = /\bsrc\s*=\s*(?:"([^"]{1,2000})"|'([^']{1,2000})')/i.exec(m[1]);
      var src = srcM ? (srcM[1] || srcM[2] || '').trim() : '';
      if (/^https?:\/\//i.test(src)) {
        result.urls.push({ original: src, visibleText: '[img src]', source: 'html-img-src' });
        var isPixel = /\bwidth\s*=\s*["']?[01]["']?/i.test(m[1]) && /\bheight\s*=\s*["']?[01]["']?/i.test(m[1]);
        result.remoteImages.push({ src: src, isTrackingPixel: isPixel });
        if (isPixel) result.trackingPixels.push(src);
      }
    }
    result.visibleText = html
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
      .replace(/<[^>]{1,300}>/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    return result;
  }

  NS.MimeParser = {
    parseHeaderParams: parseHeaderParams,
    splitMultipartBody: splitMultipartBody,
    parseMimeEntity: parseMimeEntity,
    extractUrlsFromText: extractUrlsFromText,
    extractHtmlWithDomParser: extractHtmlWithDomParser
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
