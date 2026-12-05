(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  var workerInstance = null;
  var workerFailed = false;
  var msgSeq = 0;

  function canUseWorker() {
    if (workerFailed) return false;
    if (typeof Worker === 'undefined') return false;
    if (typeof location !== 'undefined' &&
        location.protocol !== 'http:' && location.protocol !== 'https:') {
      // file:// and about:srcdoc iframes cannot resolve relative worker scripts (NFR-M3);
      // gracefully use chunked async execution per NFR-P2.
      return false;
    }
    return true;
  }

  function runInWorker(rawText, options) {
    return new Promise(function (resolve, reject) {
      try {
        if (!workerInstance) {
          workerInstance = new Worker('src/engine/worker.js');
        }
        var id = ++msgSeq;
        var onMsg = function (ev) {
          if (!ev.data || ev.data.id !== id) return;
          workerInstance.removeEventListener('message', onMsg);
          workerInstance.removeEventListener('error', onErr);
          if (ev.data.ok) resolve(ev.data.parsed);
          else reject(new Error(ev.data.error || 'Worker parse failed'));
        };
        var onErr = function (err) {
          workerInstance.removeEventListener('message', onMsg);
          workerInstance.removeEventListener('error', onErr);
          workerFailed = true;
          workerInstance = null;
          reject(err);
        };
        workerInstance.addEventListener('message', onMsg);
        workerInstance.addEventListener('error', onErr);
        workerInstance.postMessage({ id: id, rawText: rawText, options: options || {} });
      } catch (err) {
        workerFailed = true;
        reject(err);
      }
    });
  }

  /**
   * Analyze a raw email or header string asynchronously and return AnalysisResult.
   * Uses Web Worker when permitted and falls back to chunked async parsing on file://.
   */
  async function analyzeEmail(rawText, options) {
    var opts = options || {};
    var customConfig = opts.config || NS.CONFIG;
    var parsed;

    if (canUseWorker() && !opts.forceMainThread) {
      try {
        parsed = await runInWorker(rawText, {
          sizeBytes: opts.sizeBytes,
          hopDelayThresholdSec: opts.hopDelayThresholdSec
        });
        NS.EmailParser.enrichHtmlWithMainThreadDomParser(parsed);
      } catch (_workerErr) {
        parsed = await NS.EmailParser.parseEmail(rawText, opts);
      }
    } else {
      parsed = await NS.EmailParser.parseEmail(rawText, opts);
    }

    return NS.Scorer.scoreEmail(parsed, customConfig, opts);
  }

  NS.Analyzer = {
    analyzeEmail: analyzeEmail,
    canUseWorker: canUseWorker
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
