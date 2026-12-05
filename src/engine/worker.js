/* Web Worker for non-blocking parsing of large emails on http(s) origins (NFR-P2) */
'use strict';

importScripts(
  '../config/scoring-config.js',
  '../parser/encoding.js',
  '../parser/header-parser.js',
  '../parser/mime-parser.js',
  '../parser/email-parser.js'
);

self.onmessage = async function (event) {
  var msg = event.data || {};
  try {
    var parsed = await self.PhishGuard.EmailParser.parseEmail(msg.rawText, msg.options || {});
    self.postMessage({ id: msg.id, ok: true, parsed: parsed });
  } catch (err) {
    self.postMessage({
      id: msg.id,
      ok: false,
      error: err && err.message ? err.message : 'Worker analysis failed'
    });
  }
};
