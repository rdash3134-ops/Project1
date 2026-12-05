(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  /**
   * Normalize CRLF and CR line endings to LF (FR-1.5).
   */
  function normalizeLineEndings(text) {
    if (typeof text !== 'string') return '';
    return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  }

  /**
   * Decode a Uint8Array using the specified charset with safe fallbacks (NFR-R1, NFR-R2).
   */
  function decodeBytes(bytes, charset) {
    if (!bytes || bytes.length === 0) return '';
    var norm = (charset || 'utf-8').trim().toLowerCase().replace(/^["']|["']$/g, '');
    var aliases = {
      'us-ascii': 'utf-8',
      'ascii': 'utf-8',
      'latin1': 'iso-8859-1',
      'iso_8859-1': 'iso-8859-1',
      'utf8': 'utf-8',
      'cp1252': 'windows-1252',
      'win-1252': 'windows-1252',
      'cp1251': 'windows-1251',
      'ks_c_5601-1987': 'euc-kr'
    };
    var target = aliases[norm] || norm;

    if (typeof TextDecoder !== 'undefined') {
      try {
        return new TextDecoder(target, { fatal: false }).decode(bytes);
      } catch (_err) {
        try {
          return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        } catch (_err2) {
          // Fall through to manual Latin-1 decode
        }
      }
    }
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  }

  /**
   * Tolerant Base64 to Uint8Array decoder.
   */
  function decodeBase64ToBytes(b64) {
    if (!b64) return new Uint8Array(0);
    var cleaned = b64.replace(/[^A-Za-z0-9+/=]/g, '');
    if (!cleaned) return new Uint8Array(0);
    // Fix unpadded base64
    var mod = cleaned.length % 4;
    if (mod === 2) cleaned += '==';
    else if (mod === 3) cleaned += '=';
    else if (mod === 1) cleaned = cleaned.slice(0, -1);

    if (typeof atob === 'function') {
      try {
        var bin = atob(cleaned);
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) {
          bytes[i] = bin.charCodeAt(i) & 0xff;
        }
        return bytes;
      } catch (_e) {
        // Fallback below
      }
    }

    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    var lookup = new Int16Array(256);
    lookup.fill(-1);
    for (var j = 0; j < alphabet.length; j++) {
      lookup[alphabet.charCodeAt(j)] = j;
    }

    var out = [];
    for (var k = 0; k < cleaned.length; k += 4) {
      var c1 = lookup[cleaned.charCodeAt(k) & 0xff];
      var c2 = lookup[cleaned.charCodeAt(k + 1) & 0xff];
      var c3 = cleaned[k + 2] === '=' ? -2 : lookup[cleaned.charCodeAt(k + 2) & 0xff];
      var c4 = cleaned[k + 3] === '=' ? -2 : lookup[cleaned.charCodeAt(k + 3) & 0xff];
      if (c1 < 0 || c2 < 0) break;
      out.push((c1 << 2) | (c2 >> 4));
      if (c3 >= 0) {
        out.push(((c2 & 0x0f) << 4) | (c3 >> 2));
        if (c4 >= 0) {
          out.push(((c3 & 0x03) << 6) | c4);
        }
      }
    }
    return new Uint8Array(out);
  }

  /**
   * Quoted-Printable to Uint8Array decoder (RFC 2045 / RFC 2047).
   */
  function decodeQuotedPrintableToBytes(qp, isHeader) {
    if (!qp) return new Uint8Array(0);
    var text = qp;
    if (!isHeader) {
      // Soft line breaks: =\r\n or =\n
      text = text.replace(/=[ \t]*\r?\n/g, '');
    }
    var out = [];
    for (var i = 0; i < text.length; i++) {
      var ch = text[i];
      if (isHeader && ch === '_') {
        out.push(0x20);
      } else if (ch === '=' && i + 2 < text.length) {
        var hex = text.slice(i + 1, i + 3);
        if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
          out.push(parseInt(hex, 16));
          i += 2;
          continue;
        }
        out.push(ch.charCodeAt(0) & 0xff);
      } else {
        var code = text.charCodeAt(i);
        if (code <= 0xff) {
          out.push(code);
        } else {
          // Already Unicode in pasted input: encode as UTF-8 bytes
          var utf8 = new TextEncoder().encode(ch);
          for (var u = 0; u < utf8.length; u++) out.push(utf8[u]);
        }
      }
    }
    return new Uint8Array(out);
  }

  /**
   * Decode RFC 2047 encoded-words (=?charset?B|Q?text?=) in header values (FR-2.2).
   * Handles adjacent encoded words separated by linear whitespace per RFC 2047 Section 6.2.
   */
  function decodeRfc2047(value) {
    if (typeof value !== 'string' || value.indexOf('=?') === -1) {
      return value || '';
    }
    // Collapse whitespace strictly between adjacent encoded-words
    var collapsed = value.replace(/\?=([ \t\r\n]+)=\?/g, '?==?');
    var pattern = /=\?([^? \t\r\n]{1,64})\?([BbQq])\?([^?]{0,4096})\?=/g;

    // Decode consecutive same-charset words together so multi-byte UTF-8 sequences split across words decode cleanly
    var tokens = [];
    var lastIndex = 0;
    var match;
    while ((match = pattern.exec(collapsed)) !== null) {
      if (match.index > lastIndex) {
        tokens.push({ type: 'text', raw: collapsed.slice(lastIndex, match.index) });
      }
      tokens.push({
        type: 'word',
        charset: match[1].split('*')[0], // Strip optional RFC 2231 language tag
        encoding: match[2].toUpperCase(),
        payload: match[3]
      });
      lastIndex = pattern.lastIndex;
    }
    if (lastIndex < collapsed.length) {
      tokens.push({ type: 'text', raw: collapsed.slice(lastIndex) });
    }

    var result = '';
    var i = 0;
    while (i < tokens.length) {
      var tok = tokens[i];
      if (tok.type === 'text') {
        result += tok.raw;
        i++;
        continue;
      }
      // Merge consecutive encoded words of the same charset
      var charset = tok.charset;
      var byteChunks = [];
      var totalLen = 0;
      while (i < tokens.length && tokens[i].type === 'word' && tokens[i].charset.toLowerCase() === charset.toLowerCase()) {
        var cur = tokens[i];
        var bytes = cur.encoding === 'B'
          ? decodeBase64ToBytes(cur.payload)
          : decodeQuotedPrintableToBytes(cur.payload, true);
        byteChunks.push(bytes);
        totalLen += bytes.length;
        i++;
      }
      var merged = new Uint8Array(totalLen);
      var offset = 0;
      for (var c = 0; c < byteChunks.length; c++) {
        merged.set(byteChunks[c], offset);
        offset += byteChunks[c].length;
      }
      result += decodeBytes(merged, charset);
    }
    return result;
  }

  /**
   * Decode RFC 2231 / percent-encoded parameter value like utf-8''hello%20world.pdf.
   */
  function decodeRfc2231Value(raw) {
    if (!raw) return '';
    var idx1 = raw.indexOf("'");
    var idx2 = idx1 !== -1 ? raw.indexOf("'", idx1 + 1) : -1;
    var charset = 'utf-8';
    var encoded = raw;
    if (idx1 !== -1 && idx2 !== -1) {
      charset = raw.slice(0, idx1) || 'utf-8';
      encoded = raw.slice(idx2 + 1);
    }
    var bytes = [];
    for (var i = 0; i < encoded.length; i++) {
      if (encoded[i] === '%' && i + 2 < encoded.length && /^[0-9A-Fa-f]{2}$/.test(encoded.slice(i + 1, i + 3))) {
        bytes.push(parseInt(encoded.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        bytes.push(encoded.charCodeAt(i) & 0xff);
      }
    }
    return decodeBytes(new Uint8Array(bytes), charset);
  }

  /**
   * RFC 3492 Punycode decoder for a single label (without leading xn--).
   */
  function decodePunycodeLabel(input) {
    var base = 36;
    var tMin = 1;
    var tMax = 26;
    var skew = 38;
    var damp = 700;
    var initialBias = 72;
    var initialN = 128;

    function adapt(delta, numPoints, firstTime) {
      delta = firstTime ? Math.floor(delta / damp) : (delta >> 1);
      delta += Math.floor(delta / numPoints);
      var k = 0;
      while (delta > ((base - tMin) * tMax) / 2) {
        delta = Math.floor(delta / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    }

    function basicToDigit(cp) {
      if (cp >= 48 && cp <= 57) return cp - 22; // 0-9 -> 26-35
      if (cp >= 65 && cp <= 90) return cp - 65; // A-Z -> 0-25
      if (cp >= 97 && cp <= 122) return cp - 97; // a-z -> 0-25
      return base;
    }

    var output = [];
    var basicLen = input.lastIndexOf('-');
    if (basicLen < 0) basicLen = 0;
    for (var j = 0; j < basicLen; j++) {
      var code = input.charCodeAt(j);
      if (code >= 0x80) return input;
      output.push(code);
    }

    var n = initialN;
    var i = 0;
    var bias = initialBias;
    var idx = basicLen > 0 ? basicLen + 1 : 0;

    while (idx < input.length) {
      var oldi = i;
      var w = 1;
      for (var k = base; ; k += base) {
        if (idx >= input.length) return input;
        var digit = basicToDigit(input.charCodeAt(idx++));
        if (digit >= base) return input;
        i += digit * w;
        var t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias);
        if (digit < t) break;
        w *= (base - t);
      }
      var outLen = output.length + 1;
      bias = adapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      output.splice(i, 0, n);
      i++;
    }

    try {
      return String.fromCodePoint.apply(null, output);
    } catch (_e) {
      return input;
    }
  }

  function decodePunycodeDomain(domain) {
    if (!domain || typeof domain !== 'string') return '';
    return domain
      .split('.')
      .map(function (label) {
        var lower = label.toLowerCase();
        if (lower.indexOf('xn--') === 0 && lower.length > 4) {
          return decodePunycodeLabel(lower.slice(4));
        }
        return label;
      })
      .join('.');
  }

  /**
   * Synchronous pure-JS SHA-256 fallback in case crypto.subtle is unavailable.
   */
  function sha256FallbackHex(bytes) {
    var K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    var H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    var len = bytes.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[len] = 0x80;
    var view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    var W = new Uint32Array(64);
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var t = 0; t < 16; t++) {
        W[t] = view.getUint32(offset + t * 4, false);
      }
      for (var t2 = 16; t2 < 64; t2++) {
        var s0 = rotr(W[t2 - 15], 7) ^ rotr(W[t2 - 15], 18) ^ (W[t2 - 15] >>> 3);
        var s1 = rotr(W[t2 - 2], 17) ^ rotr(W[t2 - 2], 19) ^ (W[t2 - 2] >>> 10);
        W[t2] = (W[t2 - 16] + s0 + W[t2 - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3];
      var e = H[4], f = H[5], g = H[6], h = H[7];
      for (var t3 = 0; t3 < 64; t3++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + K[t3] + W[t3]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0;
      H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0;
      H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0;
      H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0;
      H[7] = (H[7] + h) >>> 0;
    }

    var hex = '';
    for (var i = 0; i < 8; i++) {
      hex += ('00000000' + H[i].toString(16)).slice(-8);
    }
    return hex;
  }

  /**
   * Compute SHA-256 hex digest using Web Crypto API (SI-1) with fallback.
   */
  async function sha256Hex(bytes) {
    if (!bytes) return '';
    if (typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.digest === 'function') {
      try {
        var buf = await crypto.subtle.digest('SHA-256', bytes);
        var arr = new Uint8Array(buf);
        var out = '';
        for (var i = 0; i < arr.length; i++) {
          out += (arr[i] < 16 ? '0' : '') + arr[i].toString(16);
        }
        return out;
      } catch (_e) {
        // Fallback below
      }
    }
    return sha256FallbackHex(bytes);
  }

  NS.Encoding = {
    normalizeLineEndings: normalizeLineEndings,
    decodeBytes: decodeBytes,
    decodeBase64ToBytes: decodeBase64ToBytes,
    decodeQuotedPrintableToBytes: decodeQuotedPrintableToBytes,
    decodeRfc2047: decodeRfc2047,
    decodeRfc2231Value: decodeRfc2231Value,
    decodePunycodeDomain: decodePunycodeDomain,
    sha256Hex: sha256Hex,
    sha256FallbackHex: sha256FallbackHex
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
