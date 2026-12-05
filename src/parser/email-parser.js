(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  function yieldToEventLoop() {
    return new Promise(function (resolve) {
      setTimeout(resolve, 0);
    });
  }

  /**
   * Parse raw email or headers-only text into a structured ParsedEmail object.
   * Never throws on malformed/truncated input (NFR-R1).
   */
  async function parseEmail(rawInput, options) {
    var opts = options || {};
    var Encoding = NS.Encoding;
    var HeaderParser = NS.HeaderParser;
    var MimeParser = NS.MimeParser;
    var Config = NS.CONFIG;

    var warnings = [];
    var rawText = typeof rawInput === 'string' ? rawInput : '';
    var sizeBytes = opts.sizeBytes || (typeof TextEncoder !== 'undefined'
      ? new TextEncoder().encode(rawText).length
      : rawText.length);

    if (sizeBytes > Config.limits.maxInputBytes) {
      throw new Error('Input exceeds maximum allowed size of 10 MB.');
    }

    var normalized = Encoding.normalizeLineEndings(rawText);
    var split = HeaderParser.splitHeaderAndBody(normalized);
    warnings = warnings.concat(split.warnings);

    var hdrRes = HeaderParser.parseHeaders(split.headerText);
    warnings = warnings.concat(hdrRes.warnings);
    var headers = hdrRes.headers;

    if (sizeBytes > 256 * 1024 && !opts.skipYield) {
      await yieldToEventLoop();
    }

    var hops = HeaderParser.parseReceivedChain(headers, opts.hopDelayThresholdSec);
    var summary = HeaderParser.buildHeaderSummary(headers, hops);

    var fromDomain = summary.addresses.from[0] ? summary.addresses.from[0].domain : '';
    var returnPathDomain = summary.addresses.returnPath[0] ? summary.addresses.returnPath[0].domain : '';
    var auth = HeaderParser.parseAuthentication(headers, fromDomain, returnPathDomain);

    var mimeCtx = {
      textParts: [],
      htmlParts: [],
      attachments: [],
      attachmentHtmlForScan: [],
      warnings: []
    };

    if (split.hasBody) {
      try {
        await MimeParser.parseMimeEntity(headers, split.bodyText, mimeCtx, 0);
      } catch (err) {
        warnings.push('MIME body parsing encountered an issue: ' + (err && err.message ? err.message : 'malformed MIME structure'));
      }
      if (mimeCtx.warnings.length > 0) {
        warnings = warnings.concat(mimeCtx.warnings);
      }
    }

    if (sizeBytes > 256 * 1024 && !opts.skipYield) {
      await yieldToEventLoop();
    }

    // Extract URLs, forms, scripts, remote images, hidden text
    var rawUrls = [];
    var forms = [];
    var scripts = [];
    var remoteImages = [];
    var trackingPixels = [];
    var hiddenTextExcerpts = [];
    var htmlVisibleTexts = [];

    for (var t = 0; t < mimeCtx.textParts.length; t++) {
      var textUrls = MimeParser.extractUrlsFromText(mimeCtx.textParts[t], 'plain-text');
      rawUrls = rawUrls.concat(textUrls);
    }

    var allHtmlToInspect = mimeCtx.htmlParts.slice();
    for (var ah = 0; ah < mimeCtx.attachmentHtmlForScan.length; ah++) {
      allHtmlToInspect.push(mimeCtx.attachmentHtmlForScan[ah].html);
    }

    for (var h = 0; h < allHtmlToInspect.length; h++) {
      var htmlInfo = MimeParser.extractHtmlWithDomParser(allHtmlToInspect[h]);
      rawUrls = rawUrls.concat(htmlInfo.urls);
      forms = forms.concat(htmlInfo.forms);
      scripts = scripts.concat(htmlInfo.scripts);
      remoteImages = remoteImages.concat(htmlInfo.remoteImages);
      trackingPixels = trackingPixels.concat(htmlInfo.trackingPixels);
      hiddenTextExcerpts = hiddenTextExcerpts.concat(htmlInfo.hiddenTextExcerpts);
      if (h < mimeCtx.htmlParts.length && htmlInfo.visibleText) {
        htmlVisibleTexts.push(htmlInfo.visibleText);
      }
      // Also catch bare URLs in visible HTML text not wrapped in <a>
      var bareHtmlUrls = MimeParser.extractUrlsFromText(htmlInfo.visibleText, 'html-text');
      rawUrls = rawUrls.concat(bareHtmlUrls);
    }

    // Deduplicate URLs preserving the richest entry (e.g. html-href with visibleText)
    var seenUrlKeys = {};
    var dedupedUrls = [];
    for (var u = 0; u < rawUrls.length; u++) {
      var item = rawUrls[u];
      var key = item.original + '||' + (item.visibleText || '');
      if (!seenUrlKeys[key]) {
        seenUrlKeys[key] = true;
        dedupedUrls.push(item);
      }
    }

    var combinedBodyText = mimeCtx.textParts.concat(htmlVisibleTexts).join('\n\n').trim();

    return {
      meta: {
        analysedAt: new Date().toISOString(),
        inputType: split.hasBody ? 'full-email' : 'headers-only',
        sizeBytes: sizeBytes,
        hasBody: split.hasBody,
        warnings: warnings
      },
      summary: summary,
      headers: headers,
      hops: hops,
      auth: auth,
      body: {
        textParts: mimeCtx.textParts,
        htmlParts: mimeCtx.htmlParts,
        combinedText: combinedBodyText,
        rawBodyPreview: split.hasBody ? split.bodyText.slice(0, 65536) : '',
        forms: forms,
        scripts: scripts,
        remoteImages: remoteImages,
        trackingPixels: trackingPixels,
        hiddenTextExcerpts: hiddenTextExcerpts
      },
      urlsRaw: dedupedUrls,
      attachments: mimeCtx.attachments
    };
  }

  /**
   * Re-extract HTML signals on main thread with DOMParser if initial parse ran in a Web Worker.
   */
  function enrichHtmlWithMainThreadDomParser(parsed) {
    if (typeof DOMParser === 'undefined' || !parsed || !parsed.body) return parsed;
    var MimeParser = NS.MimeParser;
    var htmlParts = parsed.body.htmlParts || [];
    if (htmlParts.length === 0) return parsed;

    var rawUrls = [];
    for (var t = 0; t < parsed.body.textParts.length; t++) {
      rawUrls = rawUrls.concat(MimeParser.extractUrlsFromText(parsed.body.textParts[t], 'plain-text'));
    }
    var forms = [];
    var scripts = [];
    var remoteImages = [];
    var trackingPixels = [];
    var hiddenTextExcerpts = [];
    var htmlVisibleTexts = [];

    for (var h = 0; h < htmlParts.length; h++) {
      var info = MimeParser.extractHtmlWithDomParser(htmlParts[h]);
      rawUrls = rawUrls.concat(info.urls);
      forms = forms.concat(info.forms);
      scripts = scripts.concat(info.scripts);
      remoteImages = remoteImages.concat(info.remoteImages);
      trackingPixels = trackingPixels.concat(info.trackingPixels);
      hiddenTextExcerpts = hiddenTextExcerpts.concat(info.hiddenTextExcerpts);
      if (info.visibleText) htmlVisibleTexts.push(info.visibleText);
      rawUrls = rawUrls.concat(MimeParser.extractUrlsFromText(info.visibleText, 'html-text'));
    }

    var seen = {};
    var deduped = [];
    for (var u = 0; u < rawUrls.length; u++) {
      var k = rawUrls[u].original + '||' + (rawUrls[u].visibleText || '');
      if (!seen[k]) {
        seen[k] = true;
        deduped.push(rawUrls[u]);
      }
    }

    parsed.urlsRaw = deduped;
    parsed.body.forms = forms;
    parsed.body.scripts = scripts;
    parsed.body.remoteImages = remoteImages;
    parsed.body.trackingPixels = trackingPixels;
    parsed.body.hiddenTextExcerpts = hiddenTextExcerpts;
    parsed.body.combinedText = parsed.body.textParts.concat(htmlVisibleTexts).join('\n\n').trim();
    return parsed;
  }

  NS.EmailParser = {
    parseEmail: parseEmail,
    enrichHtmlWithMainThreadDomParser: enrichHtmlWithMainThreadDomParser
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
