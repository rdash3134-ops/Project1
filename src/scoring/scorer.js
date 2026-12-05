(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  /**
   * Run all registered detection rules over a ParsedEmail, compute capped 0-100 score,
   * apply corroboration bonuses, and produce the canonical AnalysisResult (Section 4.1).
   */
  function scoreEmail(parsed, customConfig, options) {
    var config = customConfig || NS.CONFIG;
    var RE = NS.RuleEngine;
    var rules = RE.getRules();

    // Ensure mutable rule output containers start clean
    parsed.identity = { mismatches: [], lookalikes: [], homoglyphs: [] };
    parsed.bodyFlags = [];
    parsed._analyzedUrls = null;

    var allFindings = [];
    var ruleTotals = {};
    var triggeredRuleIds = {};

    for (var i = 0; i < rules.length; i++) {
      var rule = rules[i];
      var ruleFindings = [];
      try {
        ruleFindings = rule.evaluate(parsed, config, options) || [];
      } catch (err) {
        parsed.meta.warnings.push('Rule ' + rule.id + ' failed safely: ' + (err && err.message ? err.message : 'error'));
        continue;
      }

      var ruleMeta = (config.rules && config.rules[rule.id]) || {};
      var maxForRule = typeof ruleMeta.maxTotal === 'number' ? ruleMeta.maxTotal : 100;

      for (var j = 0; j < ruleFindings.length; j++) {
        var f = ruleFindings[j];
        triggeredRuleIds[f.ruleId] = true;
        var prev = ruleTotals[f.ruleId] || 0;
        var effectiveWeight = f.weight;
        if (f.weight > 0 && prev + f.weight > maxForRule) {
          effectiveWeight = Math.max(0, maxForRule - prev);
        }
        ruleTotals[f.ruleId] = prev + effectiveWeight;
        allFindings.push({
          ruleId: f.ruleId,
          severity: f.severity,
          title: f.title,
          explanation: f.explanation,
          action: f.action,
          weight: effectiveWeight,
          technicalDetail: f.technicalDetail || ''
        });
      }
    }

    // Evaluate corroboration bonuses (Section 4.2)
    var bonuses = config.corroborationBonuses || [];
    for (var b = 0; b < bonuses.length; b++) {
      var bonus = bonuses[b];
      var satisfied = bonus.requiresAll.every(function (group) {
        return group.some(function (id) { return Boolean(triggeredRuleIds[id]); });
      });
      if (satisfied) {
        allFindings.push({
          ruleId: bonus.id,
          severity: bonus.severity || 'High',
          title: bonus.title,
          explanation: bonus.explanation,
          action: bonus.action,
          weight: bonus.bonus,
          technicalDetail: 'Corroborating signals: ' + bonus.requiresAll.map(function (g) {
            return g.filter(function (id) { return triggeredRuleIds[id]; }).join('/');
          }).join(' + ')
        });
      }
    }

    var rawScore = 0;
    for (var k = 0; k < allFindings.length; k++) {
      rawScore += allFindings[k].weight;
    }
    var cappedScore = Math.max(0, Math.min(100, Math.round(rawScore)));

    var t = config.verdictThresholds;
    var verdict = 'Low';
    if (cappedScore >= t.criticalMin) verdict = 'Critical';
    else if (cappedScore > t.mediumMax) verdict = 'High';
    else if (cappedScore > t.lowMax) verdict = 'Medium';

    // Sort findings: highest weight first, then severity order
    var sevRank = { High: 3, Medium: 2, Low: 1, Info: 0 };
    allFindings.sort(function (a, b) {
      if (b.weight !== a.weight) return b.weight - a.weight;
      return (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
    });

    var urlsOut = parsed._analyzedUrls ? parsed._analyzedUrls.urls : [];

    // Canonical AnalysisResult matching SRS Section 4.1
    return {
      meta: {
        analysedAt: parsed.meta.analysedAt,
        inputType: parsed.meta.inputType,
        sizeBytes: parsed.meta.sizeBytes,
        hasBody: parsed.meta.hasBody,
        warnings: parsed.meta.warnings
      },
      summary: {
        from: parsed.summary.from,
        to: parsed.summary.to,
        cc: parsed.summary.cc,
        subject: parsed.summary.subject,
        date: parsed.summary.date,
        messageId: parsed.summary.messageId,
        replyTo: parsed.summary.replyTo,
        returnPath: parsed.summary.returnPath,
        sender: parsed.summary.sender,
        xMailer: parsed.summary.xMailer
      },
      headers: parsed.headers.map(function (h) {
        return {
          name: h.name,
          rawValue: h.rawValue,
          decodedValue: h.decodedValue
        };
      }),
      hops: parsed.hops.map(function (h) {
        return {
          index: h.index,
          from: h.from,
          by: h.by,
          ip: h.ip,
          ipType: h.ipType,
          protocol: h.protocol,
          timestamp: h.timestamp,
          delaySec: h.delaySec,
          flags: h.flags
        };
      }),
      auth: {
        spf: parsed.auth.spf,
        dkim: parsed.auth.dkim,
        dmarc: parsed.auth.dmarc,
        arc: parsed.auth.arc,
        alignment: parsed.auth.alignment,
        present: parsed.auth.present,
        hasAuthResultsHeader: parsed.auth.hasAuthResultsHeader,
        multipleAuthResultsWarning: parsed.auth.multipleAuthResultsWarning,
        dmarcPolicy: parsed.auth.dmarcPolicy,
        dmarcDisposition: parsed.auth.dmarcDisposition,
        dkimDomain: parsed.auth.dkimDomain,
        dkimSelector: parsed.auth.dkimSelector,
        dkimSignatures: parsed.auth.dkimSignatures,
        spfDomain: parsed.auth.spfDomain,
        receivedSpf: parsed.auth.receivedSpf,
        arcSeals: parsed.auth.arcSeals,
        allAuthResults: parsed.auth.allAuthResults
      },
      identity: parsed.identity,
      urls: urlsOut,
      attachments: parsed.attachments,
      bodyFlags: parsed.bodyFlags,
      bodyView: {
        textPreview: (parsed.body.combinedText || '').slice(0, 100000),
        htmlSourcePreview: (parsed.body.htmlParts || []).join('\n<!-- part -->\n').slice(0, 100000),
        forms: parsed.body.forms,
        scripts: parsed.body.scripts,
        remoteImages: parsed.body.remoteImages,
        trackingPixels: parsed.body.trackingPixels,
        hiddenTextExcerpts: parsed.body.hiddenTextExcerpts
      },
      findings: allFindings,
      score: {
        value: cappedScore,
        rawTotal: rawScore,
        verdict: verdict,
        guidance: config.verdictGuidance[verdict] || ''
      }
    };
  }

  NS.Scorer = {
    scoreEmail: scoreEmail
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
