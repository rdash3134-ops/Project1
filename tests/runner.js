(function (root) {
  'use strict';

  document.addEventListener('DOMContentLoaded', async function () {
    var tests = root.PhishGuardTests || [];
    var summaryEl = document.getElementById('summary');
    var resultsEl = document.getElementById('results');
    var evalEl = document.getElementById('eval-metrics');

    var passed = 0;
    var failed = 0;
    var details = [];

    for (var i = 0; i < tests.length; i++) {
      var t = tests[i];
      var t0 = performance.now();
      var ok = true;
      var errMsg = '';
      try {
        await t.fn();
        passed++;
      } catch (err) {
        ok = false;
        failed++;
        errMsg = err && err.message ? err.message : String(err);
      }
      var ms = Math.round(performance.now() - t0);
      details.push({ suite: t.suite, name: t.name, ok: ok, ms: ms, error: errMsg });

      var row = document.createElement('div');
      row.className = ok ? 'pass' : 'fail';
      row.textContent = (ok ? 'PASS' : 'FAIL') + ' [' + t.suite + '] ' + t.name + ' (' + ms + ' ms)' + (errMsg ? ' — ' + errMsg : '');
      resultsEl.appendChild(row);
    }

    summaryEl.textContent = 'Completed ' + tests.length + ' tests: ' + passed + ' passed, ' + failed + ' failed.';
    if (root.__EVAL_200_METRICS__) {
      evalEl.textContent = '200-Email Evaluation Metrics:\n' + JSON.stringify(root.__EVAL_200_METRICS__, null, 2);
    }
    root.__TEST_RESULTS__ = {
      total: tests.length,
      passed: passed,
      failed: failed,
      eval200: root.__EVAL_200_METRICS__ || null,
      details: details
    };
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
