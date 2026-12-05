(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});
  var RE = NS.RuleEngine;

  function getExtensions(filename) {
    if (!filename || typeof filename !== 'string') return [];
    // Strip trailing dots/spaces
    var clean = filename.trim().replace(/[. ]+$/, '');
    var parts = clean.split('.');
    if (parts.length < 2) return [];
    return parts.slice(1).map(function (p) { return p.toLowerCase(); });
  }

  function hasBidiOverride(str) {
    return /[\u202A-\u202E\u2066-\u2069]/.test(str || '');
  }

  // ATT-001: High-risk attachment extension (FR-7.2)
  RE.registerRule({
    id: 'ATT-001',
    description: 'Flag high-risk attachment file extensions.',
    evaluate: function (parsed, config) {
      var atts = parsed.attachments || [];
      var risky = config.highRiskExtensions || [];
      var findings = [];

      for (var i = 0; i < atts.length; i++) {
        var att = atts[i];
        var exts = getExtensions(att.filename);
        var finalExt = exts.length > 0 ? exts[exts.length - 1] : '';
        if (finalExt && risky.indexOf(finalExt) !== -1) {
          if (att.flags.indexOf('high_risk_extension') === -1) att.flags.push('high_risk_extension');
          findings.push(RE.makeFinding(config, 'ATT-001', {
            title: 'High-risk attachment extension (.' + finalExt + '): ' + att.filename,
            explanation: 'The attachment "' + att.filename + '" uses the ".' + finalExt + '" file type, which can execute code, run macros, or render deceptive local pages.',
            action: 'Do not open or save this attachment unless you independently verified it with the sender.',
            technicalDetail: 'Filename=' + att.filename + ' | Type=' + att.type + ' | SHA-256=' + att.sha256
          }));
        }
      }
      return findings;
    }
  });

  // ATT-002: Double extensions and right-to-left override characters (FR-7.3)
  RE.registerRule({
    id: 'ATT-002',
    description: 'Flag double extensions (e.g. invoice.pdf.exe) and right-to-left override characters in filenames.',
    evaluate: function (parsed, config) {
      var atts = parsed.attachments || [];
      var risky = config.highRiskExtensions || [];
      var benignDocExts = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'gif', 'csv', 'rtf'];
      var findings = [];

      for (var i = 0; i < atts.length; i++) {
        var att = atts[i];
        var bidi = hasBidiOverride(att.filename);
        var exts = getExtensions(att.filename);
        var hasDoubleExt = false;
        if (exts.length >= 2) {
          var prevExt = exts[exts.length - 2];
          var lastExt = exts[exts.length - 1];
          if (benignDocExts.indexOf(prevExt) !== -1 && (risky.indexOf(lastExt) !== -1 || lastExt === 'zip' || lastExt === 'rar' || lastExt === '7z')) {
            hasDoubleExt = true;
          }
        }

        if (bidi || hasDoubleExt) {
          if (bidi && att.flags.indexOf('rtl_override') === -1) att.flags.push('rtl_override');
          if (hasDoubleExt && att.flags.indexOf('double_extension') === -1) att.flags.push('double_extension');
          var reason = bidi && hasDoubleExt
            ? 'uses both a right-to-left override control character and a disguised double extension'
            : (bidi ? 'contains a hidden right-to-left Unicode override character to disguise the true extension'
              : 'uses a double extension (.' + exts.slice(-2).join('.') + ') to look like a harmless document');

          findings.push(RE.makeFinding(config, 'ATT-002', {
            title: (bidi ? 'RTL override' : 'Double extension') + ' detected in attachment filename',
            explanation: 'The attachment "' + att.filename + '" ' + reason + '.',
            action: 'Delete or quarantine this message immediately; do not open the attachment.',
            technicalDetail: 'Filename=' + att.filename + ' | SHA-256=' + att.sha256
          }));
        }
      }
      return findings;
    }
  });

  // ATT-003: Declared Content-Type vs filename extension mismatch (FR-7.4)
  RE.registerRule({
    id: 'ATT-003',
    description: 'Flag mismatches between declared MIME Content-Type and filename extension.',
    evaluate: function (parsed, config) {
      var atts = parsed.attachments || [];
      var map = config.mimeExtensionMap || {};
      var findings = [];

      for (var i = 0; i < atts.length; i++) {
        var att = atts[i];
        var ct = (att.type || '').toLowerCase();
        var exts = getExtensions(att.filename);
        var finalExt = exts.length > 0 ? exts[exts.length - 1] : '';
        if (!ct || !finalExt || ct === 'application/octet-stream') continue;

        var expected = map[ct];
        if (expected && expected.indexOf(finalExt) === -1) {
          if (att.flags.indexOf('mime_extension_mismatch') === -1) att.flags.push('mime_extension_mismatch');
          findings.push(RE.makeFinding(config, 'ATT-003', {
            title: 'Attachment MIME type (' + ct + ') mismatches .' + finalExt + ' extension',
            explanation: 'The email declares "' + att.filename + '" as "' + ct + '", which does not match its ".' + finalExt + '" filename extension.',
            action: 'Treat mismatched attachments as suspicious and do not open them.',
            technicalDetail: 'Filename=' + att.filename + ' | Declared=' + ct + ' | Expected=.' + expected.join(', .')
          }));
        }
      }
      return findings;
    }
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
