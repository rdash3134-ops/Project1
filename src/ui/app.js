(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  document.addEventListener('DOMContentLoaded', function () {
    var Dom = NS.Dom;
    var el = Dom.el;
    var clearNode = Dom.clearNode;
    var Analyzer = NS.Analyzer;
    var Exporter = NS.Exporter;
    var Config = NS.CONFIG;

    // In-memory state only (NFR-S1: never persisted to storage)
    var currentResult = null;
    var redactRecipients = false;
    var headerShowRaw = false;
    var headerFilterQuery = '';
    var currentTheme = 'system';

    // Elements
    var sampleSelect = document.getElementById('sample-select');
    var dropZone = document.getElementById('drop-zone');
    var fileInput = document.getElementById('file-input');
    var fileMetaBadge = document.getElementById('file-meta-badge');
    var rawTextarea = document.getElementById('raw-email-input');
    var inputAlert = document.getElementById('input-alert');
    var analyseBtn = document.getElementById('analyse-btn');
    var clearBtn = document.getElementById('clear-btn');
    var delayThresholdInput = document.getElementById('delay-threshold-input');
    var themeToggleBtn = document.getElementById('theme-toggle-btn');
    var liveAnnouncer = document.getElementById('live-announcer');

    var resultsSection = document.getElementById('results-section');
    var gaugeArc = document.getElementById('gauge-arc');
    var scoreMeter = document.getElementById('score-meter');
    var scoreValueEl = document.getElementById('score-value');
    var verdictBadge = document.getElementById('verdict-badge');
    var verdictGuidance = document.getElementById('verdict-guidance');
    var inputModeBadge = document.getElementById('input-mode-badge');
    var analysisTimeBadge = document.getElementById('analysis-time-badge');
    var findingsCountBadge = document.getElementById('findings-count-badge');
    var topFindingsList = document.getElementById('top-findings-list');
    var warningsBanner = document.getElementById('warnings-banner');

    var tabButtons = Array.prototype.slice.call(document.querySelectorAll('.tab-btn'));
    var tabPanels = {
      'tab-overview': document.getElementById('panel-overview'),
      'tab-headers': document.getElementById('panel-headers'),
      'tab-delivery': document.getElementById('panel-delivery'),
      'tab-auth': document.getElementById('panel-auth'),
      'tab-urls': document.getElementById('panel-urls'),
      'tab-attachments': document.getElementById('panel-attachments'),
      'tab-body': document.getElementById('panel-body'),
      'tab-report': document.getElementById('panel-report')
    };

    function announce(message) {
      liveAnnouncer.textContent = '';
      setTimeout(function () { liveAnnouncer.textContent = message; }, 20);
    }

    function showInputAlert(type, message) {
      clearNode(inputAlert);
      inputAlert.className = 'alert alert-' + type;
      inputAlert.textContent = message;
      inputAlert.classList.remove('hidden');
    }

    function hideInputAlert() {
      inputAlert.classList.add('hidden');
      inputAlert.textContent = '';
    }

    // Populate samples dropdown (FR-1.6)
    (NS.Samples || []).forEach(function (sample) {
      sampleSelect.appendChild(el('option', { value: sample.id }, sample.label));
    });

    sampleSelect.addEventListener('change', function () {
      var id = sampleSelect.value;
      if (!id) return;
      var found = (NS.Samples || []).find(function (s) { return s.id === id; });
      if (found) {
        hideInputAlert();
        rawTextarea.value = found.raw;
        fileMetaBadge.textContent = 'Sample: ' + found.category;
        fileMetaBadge.classList.remove('hidden');
        announce('Loaded sample email: ' + found.label);
      }
    });

    // Theme cycling (in-memory only, defaults to system per UI-3)
    themeToggleBtn.addEventListener('click', function () {
      if (currentTheme === 'system') {
        currentTheme = 'light';
        document.documentElement.setAttribute('data-theme', 'light');
        themeToggleBtn.textContent = 'Theme: Light';
      } else if (currentTheme === 'light') {
        currentTheme = 'dark';
        document.documentElement.setAttribute('data-theme', 'dark');
        themeToggleBtn.textContent = 'Theme: Dark';
      } else {
        currentTheme = 'system';
        document.documentElement.removeAttribute('data-theme');
        themeToggleBtn.textContent = 'Theme: System';
      }
    });

    // File handling (FR-1.2, FR-1.3, FR-1.8)
    function handleFile(file) {
      if (!file) return;
      hideInputAlert();
      var lowerName = (file.name || '').toLowerCase();

      if (lowerName.slice(-4) === '.msg') {
        showInputAlert(
          'info',
          'Outlook .msg files use a proprietary binary format. To analyse safely offline, open the .msg in Outlook and choose File -> Save As -> .eml (or copy the raw Internet Headers), then upload or paste the .eml/.txt here.'
        );
        announce('Outlook .msg guidance displayed.');
        return;
      }

      if (lowerName.slice(-4) !== '.eml' && lowerName.slice(-4) !== '.txt' &&
          file.type !== 'message/rfc822' && file.type !== 'text/plain' && file.type !== '') {
        showInputAlert('error', 'Unsupported file type "' + file.name + '". Please upload a .eml or .txt file.');
        return;
      }

      if (file.size > Config.limits.maxInputBytes) {
        showInputAlert(
          'error',
          'File "' + file.name + '" is ' + (file.size / (1024 * 1024)).toFixed(2) + ' MB, exceeding the 10 MB limit.'
        );
        announce('File rejected: larger than 10 MB.');
        return;
      }

      var reader = new FileReader();
      reader.onload = function () {
        rawTextarea.value = typeof reader.result === 'string' ? reader.result : '';
        fileMetaBadge.textContent = file.name + ' (' + (file.size / 1024).toFixed(1) + ' KB)';
        fileMetaBadge.classList.remove('hidden');
        announce('Loaded file ' + file.name + '. Click Analyse Email to inspect.');
      };
      reader.onerror = function () {
        showInputAlert('error', 'Could not read file "' + file.name + '".');
      };
      reader.readAsText(file);
    }

    fileInput.addEventListener('change', function (ev) {
      var f = ev.target.files && ev.target.files[0];
      if (f) handleFile(f);
    });

    dropZone.addEventListener('dragover', function (ev) {
      ev.preventDefault();
      dropZone.classList.add('drag-over');
    });
    dropZone.addEventListener('dragleave', function () {
      dropZone.classList.remove('drag-over');
    });
    dropZone.addEventListener('drop', function (ev) {
      ev.preventDefault();
      dropZone.classList.remove('drag-over');
      var f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
      if (f) handleFile(f);
    });

    // Clear all input & results from memory (FR-1.7)
    clearBtn.addEventListener('click', function () {
      currentResult = null;
      rawTextarea.value = '';
      fileInput.value = '';
      sampleSelect.value = '';
      headerFilterQuery = '';
      fileMetaBadge.classList.add('hidden');
      fileMetaBadge.textContent = '';
      hideInputAlert();
      resultsSection.classList.add('hidden');
      Object.keys(tabPanels).forEach(function (k) { clearNode(tabPanels[k]); });
      clearNode(topFindingsList);
      announce('Cleared all email input and analysis results from memory.');
    });

    // Tab switching + keyboard arrow navigation (NFR-A2, NFR-A3)
    function activateTab(btn) {
      tabButtons.forEach(function (b) {
        var isTarget = b === btn;
        b.classList.toggle('active', isTarget);
        b.setAttribute('aria-selected', isTarget ? 'true' : 'false');
        b.setAttribute('tabindex', isTarget ? '0' : '-1');
        var panel = tabPanels[b.id];
        if (panel) panel.classList.toggle('hidden', !isTarget);
      });
    }

    tabButtons.forEach(function (btn, idx) {
      btn.addEventListener('click', function () { activateTab(btn); });
      btn.addEventListener('keydown', function (ev) {
        var nextIdx = null;
        if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % tabButtons.length;
        else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
        else if (ev.key === 'Home') nextIdx = 0;
        else if (ev.key === 'End') nextIdx = tabButtons.length - 1;
        if (nextIdx !== null) {
          ev.preventDefault();
          activateTab(tabButtons[nextIdx]);
          tabButtons[nextIdx].focus();
        }
      });
    });

    // Render helpers
    function renderFindingCard(f) {
      var card = el('article', { className: 'finding-card sev-' + f.severity });
      var top = el('div', { className: 'finding-top' }, [
        el('div', { className: 'finding-title-wrap' }, [
          Dom.severityBadge(f.severity),
          el('span', null, f.title)
        ]),
        el('span', { className: 'badge badge-neutral' }, (f.weight > 0 ? '+' + f.weight : '0') + ' pts (' + f.ruleId + ')')
      ]);
      card.appendChild(top);
      card.appendChild(el('p', { className: 'finding-body' }, f.explanation));
      card.appendChild(el('p', { className: 'finding-action' }, [el('strong', null, 'Recommended action: '), f.action]));
      if (f.technicalDetail) {
        card.appendChild(el('details', { className: 'finding-tech' }, [
          el('summary', null, 'Technical detail'),
          el('pre', null, f.technicalDetail)
        ]));
      }
      return card;
    }

    function renderOverview(res) {
      var panel = tabPanels['tab-overview'];
      clearNode(panel);

      var summaryFields = [
        ['From', res.summary.from],
        ['To', res.summary.to],
        ['Cc', res.summary.cc],
        ['Subject', res.summary.subject],
        ['Date', res.summary.date],
        ['Message-ID', res.summary.messageId],
        ['Reply-To', res.summary.replyTo],
        ['Return-Path', res.summary.returnPath],
        ['Sender', res.summary.sender],
        ['X-Mailer / User-Agent', res.summary.xMailer]
      ];

      panel.appendChild(el('h3', null, 'Key Message Fields'));
      var grid = el('div', { className: 'kv-grid' });
      summaryFields.forEach(function (pair) {
        grid.appendChild(el('div', { className: 'kv-card' }, [
          el('div', { className: 'kv-label' }, pair[0]),
          el('div', { className: 'kv-value' }, pair[1] || '(not present)')
        ]));
      });
      panel.appendChild(grid);

      panel.appendChild(el('h3', null, 'Score Contribution Breakdown'));
      var weighted = res.findings.filter(function (f) { return f.weight > 0; });
      if (weighted.length === 0) {
        panel.appendChild(el('p', { className: 'muted' }, 'No risk points were added by any detection rule.'));
      } else {
        var tbody = el('tbody');
        weighted.forEach(function (f) {
          tbody.appendChild(el('tr', null, [
            el('td', { className: 'code-inline' }, f.ruleId),
            el('td', null, Dom.severityBadge(f.severity)),
            el('td', null, f.title),
            el('td', { className: 'code-inline' }, '+' + f.weight)
          ]));
        });
        tbody.appendChild(el('tr', null, [
          el('td', { colSpan: 3 }, el('strong', null, 'Total Risk Score (capped at 100)')),
          el('td', { className: 'code-inline' }, el('strong', null, res.score.value + ' / 100 (' + res.score.verdict + ')'))
        ]));
        panel.appendChild(el('div', { className: 'table-wrap' }, [
          el('table', { className: 'data-table' }, [
            el('thead', null, el('tr', null, [
              el('th', null, 'Rule ID'),
              el('th', null, 'Severity'),
              el('th', null, 'Indicator'),
              el('th', null, 'Contribution')
            ])),
            tbody
          ])
        ]));
      }
    }

    function renderHeadersTab(res) {
      var panel = tabPanels['tab-headers'];
      clearNode(panel);

      var filterInput = el('input', {
        type: 'search',
        className: 'text-input',
        placeholder: 'Filter headers by name or value...',
        value: headerFilterQuery,
        'aria-label': 'Filter headers by name or value',
        onInput: function (ev) {
          headerFilterQuery = ev.target.value;
          updateHeaderRows();
        }
      });

      var toggleBtn = el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: function () {
          headerShowRaw = !headerShowRaw;
          toggleBtn.textContent = headerShowRaw ? 'Showing: Raw Values' : 'Showing: Decoded (RFC 2047)';
          updateHeaderRows();
        }
      }, headerShowRaw ? 'Showing: Raw Values' : 'Showing: Decoded (RFC 2047)');

      var countLabel = el('span', { className: 'muted' });
      panel.appendChild(el('div', { className: 'filter-bar' }, [filterInput, toggleBtn, countLabel]));

      var tbody = el('tbody');
      panel.appendChild(el('div', { className: 'table-wrap' }, [
        el('table', { className: 'data-table' }, [
          el('thead', null, el('tr', null, [
            el('th', null, '#'),
            el('th', null, 'Header Name'),
            el('th', null, 'Value')
          ])),
          tbody
        ])
      ]));

      function updateHeaderRows() {
        clearNode(tbody);
        var q = headerFilterQuery.trim().toLowerCase();
        var shown = 0;
        res.headers.forEach(function (h, idx) {
          var val = headerShowRaw ? h.rawValue : h.decodedValue;
          if (q && h.name.toLowerCase().indexOf(q) === -1 && (val || '').toLowerCase().indexOf(q) === -1) {
            return;
          }
          shown++;
          tbody.appendChild(el('tr', null, [
            el('td', null, String(idx + 1)),
            el('td', { className: 'code-inline' }, h.name),
            el('td', { className: 'code-inline' }, val)
          ]));
        });
        countLabel.textContent = shown + ' of ' + res.headers.length + ' headers';
      }

      updateHeaderRows();
    }

    function renderDeliveryPathTab(res) {
      var panel = tabPanels['tab-delivery'];
      clearNode(panel);

      if (!res.hops || res.hops.length === 0) {
        panel.appendChild(el('p', { className: 'muted' }, 'No Received headers were found to reconstruct a delivery path.'));
        return;
      }

      panel.appendChild(el('p', { className: 'muted' }, 'Ordered from origin (Hop 1) to final receiving server (bottom-to-top per RFC 5322).'));
      var timeline = el('div', { className: 'timeline' });

      res.hops.forEach(function (hop) {
        var ipBadge = hop.ip
          ? el('span', { className: 'badge ' + (hop.ipType === 'public' ? 'badge-info' : 'badge-neutral') }, NS.RuleEngine.defangHost(hop.ip) + ' (' + hop.ipType + ')')
          : el('span', { className: 'badge badge-neutral' }, 'No IP recorded');

        var delayBadge = null;
        if (hop.delaySec !== null && hop.delaySec !== undefined) {
          var isNonMono = hop.flags.indexOf('non_monotonic_timestamp') !== -1;
          var isLong = hop.flags.indexOf('excessive_delay') !== -1;
          delayBadge = el('span', {
            className: 'badge ' + (isNonMono ? 'badge-high' : isLong ? 'badge-medium' : 'badge-low')
          }, (isNonMono ? 'Clock reversal: ' : 'Delay: +') + hop.delaySec + 's');
        }

        var flagBadges = hop.flags.map(function (fl) {
          return el('span', { className: 'badge badge-medium' }, fl);
        });

        var head = el('div', { className: 'hop-head' }, [
          el('strong', null, 'Hop ' + hop.index + ': ' + (hop.from || 'unknown') + ' \u2192 ' + (hop.by || 'unknown')),
          el('div', { className: 'mode-badges' }, [ipBadge, delayBadge].concat(flagBadges))
        ]);

        var meta = el('div', { className: 'hop-meta' }, [
          el('span', null, 'Protocol: ' + (hop.protocol || 'unknown')),
          el('span', null, 'Timestamp: ' + (hop.timestamp || 'not present'))
        ]);

        timeline.appendChild(el('div', { className: 'hop-card' }, [head, meta]));
      });

      panel.appendChild(timeline);
    }

    function renderAuthTab(res) {
      var panel = tabPanels['tab-auth'];
      clearNode(panel);

      var a = res.auth;
      if (!a.present) {
        panel.appendChild(el('div', { className: 'alert alert-warning' },
          'Authentication results are absent from the supplied headers. Absence of SPF/DKIM/DMARC records reduces confidence in the sender identity.'
        ));
      }
      if (a.multipleAuthResultsWarning) {
        panel.appendChild(el('div', { className: 'alert alert-warning' },
          'Multiple Authentication-Results headers detected. Only the topmost instance added by your receiving server is treated as authoritative to guard against header injection.'
        ));
      }

      function statusBadge(val) {
        if (val === 'pass' || val === 'aligned') return Dom.severityBadge('Low', val);
        if (val === 'fail' || val === 'misaligned') return Dom.severityBadge('High', val);
        if (val === 'softfail' || val === 'temperror' || val === 'permerror') return Dom.severityBadge('Medium', val);
        return Dom.severityBadge('Info', val || 'none');
      }

      var cards = el('div', { className: 'auth-cards' }, [
        el('div', { className: 'kv-card' }, [
          el('div', { className: 'kv-label' }, 'SPF'),
          el('div', { className: 'kv-value' }, [statusBadge(a.spf), ' ', el('span', null, 'Align: '), statusBadge(a.alignment.spf)]),
          el('div', { className: 'muted' }, 'Domain: ' + (a.spfDomain || '(none)'))
        ]),
        el('div', { className: 'kv-card' }, [
          el('div', { className: 'kv-label' }, 'DKIM'),
          el('div', { className: 'kv-value' }, [statusBadge(a.dkim), ' ', el('span', null, 'Align: '), statusBadge(a.alignment.dkim)]),
          el('div', { className: 'muted' }, 'Domain: ' + (a.dkimDomain || '(none)') + (a.dkimSelector ? ' (s=' + a.dkimSelector + ')' : ''))
        ]),
        el('div', { className: 'kv-card' }, [
          el('div', { className: 'kv-label' }, 'DMARC'),
          el('div', { className: 'kv-value' }, statusBadge(a.dmarc)),
          el('div', { className: 'muted' }, 'Policy: ' + (a.dmarcPolicy || 'n/a') + (a.dmarcDisposition ? ' | Disposition: ' + a.dmarcDisposition : ''))
        ]),
        el('div', { className: 'kv-card' }, [
          el('div', { className: 'kv-label' }, 'ARC Chain'),
          el('div', { className: 'kv-value' }, statusBadge(a.arc || 'not present')),
          el('div', { className: 'muted' }, a.arcSeals && a.arcSeals.length ? a.arcSeals.length + ' ARC seal(s)' : 'No ARC headers')
        ])
      ]);
      panel.appendChild(cards);

      if (a.dkimSignatures && a.dkimSignatures.length > 0) {
        panel.appendChild(el('h3', null, 'DKIM-Signature Details'));
        var tbody = el('tbody');
        a.dkimSignatures.forEach(function (sig) {
          tbody.appendChild(el('tr', null, [
            el('td', { className: 'code-inline' }, sig.domain || '(none)'),
            el('td', { className: 'code-inline' }, sig.selector || '(none)'),
            el('td', { className: 'code-inline' }, sig.algorithm || '(none)'),
            el('td', { className: 'code-inline' }, (sig.signedHeaders || []).join(', '))
          ]));
        });
        panel.appendChild(el('div', { className: 'table-wrap' }, [
          el('table', { className: 'data-table' }, [
            el('thead', null, el('tr', null, [
              el('th', null, 'Domain (d=)'),
              el('th', null, 'Selector (s=)'),
              el('th', null, 'Algorithm (a=)'),
              el('th', null, 'Signed Headers (h=)')
            ])),
            tbody
          ])
        ]));
      }
    }

    function renderUrlsTab(res) {
      var panel = tabPanels['tab-urls'];
      clearNode(panel);

      if (!res.urls || res.urls.length === 0) {
        panel.appendChild(el('p', { className: 'muted' }, 'No URLs were extracted from this message.'));
        return;
      }

      var copyStatus = el('span', { className: 'muted' });
      var copyBtn = el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: async function () {
          var list = res.urls.map(function (u) { return u.defanged; }).join('\n');
          var ok = await Dom.copyTextToClipboard(list);
          copyStatus.textContent = ok ? 'Copied ' + res.urls.length + ' defanged URL(s).' : 'Clipboard unavailable.';
        }
      }, 'Copy Defanged URL List');

      panel.appendChild(el('div', { className: 'filter-bar' }, [
        copyBtn,
        copyStatus,
        el('span', { className: 'badge badge-info' }, 'Safety: All URLs are defanged and never clickable')
      ]));

      var tbody = el('tbody');
      res.urls.forEach(function (u) {
        var flagWrap = el('div', { className: 'mode-badges' });
        if (u.flags.length === 0) {
          flagWrap.appendChild(el('span', { className: 'badge badge-neutral' }, 'none'));
        } else {
          u.flags.forEach(function (fl) {
            var isRisk = fl.indexOf('gateway_wrapped') !== 0;
            flagWrap.appendChild(el('span', { className: 'badge ' + (isRisk ? 'badge-high' : 'badge-info') }, fl));
          });
        }
        tbody.appendChild(el('tr', null, [
          el('td', { className: 'code-inline' }, u.defanged),
          el('td', { className: 'code-inline' }, NS.RuleEngine.defangHost(u.host || '(none)')),
          el('td', null, u.visibleText || '(none)'),
          el('td', null, u.source),
          el('td', null, flagWrap)
        ]));
      });

      panel.appendChild(el('div', { className: 'table-wrap' }, [
        el('table', { className: 'data-table' }, [
          el('thead', null, el('tr', null, [
            el('th', null, 'Defanged URL'),
            el('th', null, 'Host'),
            el('th', null, 'Visible Link Text'),
            el('th', null, 'Source'),
            el('th', null, 'Flags')
          ])),
          tbody
        ])
      ]));
    }

    function renderAttachmentsTab(res) {
      var panel = tabPanels['tab-attachments'];
      clearNode(panel);

      if (!res.attachments || res.attachments.length === 0) {
        panel.appendChild(el('p', { className: 'muted' }, 'No MIME attachments detected.'));
        return;
      }

      panel.appendChild(el('div', { className: 'alert alert-info' },
        'Attachments are hashed locally with SHA-256 and never opened, rendered, or executed.'
      ));

      var tbody = el('tbody');
      res.attachments.forEach(function (att) {
        var flagWrap = el('div', { className: 'mode-badges' });
        if (!att.flags || att.flags.length === 0) {
          flagWrap.appendChild(el('span', { className: 'badge badge-neutral' }, 'none'));
        } else {
          att.flags.forEach(function (fl) {
            flagWrap.appendChild(el('span', { className: 'badge badge-high' }, fl));
          });
        }
        var copyHashBtn = el('button', {
          type: 'button',
          className: 'btn btn-ghost btn-sm',
          onClick: async function () {
            await Dom.copyTextToClipboard(att.sha256);
            copyHashBtn.textContent = 'Copied!';
            setTimeout(function () { copyHashBtn.textContent = 'Copy SHA-256'; }, 1500);
          }
        }, 'Copy SHA-256');

        tbody.appendChild(el('tr', null, [
          el('td', { className: 'code-inline' }, att.filename),
          el('td', { className: 'code-inline' }, att.type),
          el('td', null, att.size + ' B'),
          el('td', null, flagWrap),
          el('td', null, [
            el('div', { className: 'code-inline' }, att.sha256),
            copyHashBtn
          ])
        ]));
      });

      panel.appendChild(el('div', { className: 'table-wrap' }, [
        el('table', { className: 'data-table' }, [
          el('thead', null, el('tr', null, [
            el('th', null, 'Filename'),
            el('th', null, 'Declared Content-Type'),
            el('th', null, 'Size'),
            el('th', null, 'Flags'),
            el('th', null, 'SHA-256 Hash')
          ])),
          tbody
        ])
      ]));
    }

    function renderBodyTab(res) {
      var panel = tabPanels['tab-body'];
      clearNode(panel);

      if (!res.meta.hasBody) {
        panel.appendChild(el('p', { className: 'muted' }, 'Headers-only input detected. Body heuristics were skipped.'));
        return;
      }

      panel.appendChild(el('h3', null, 'Matched Body Heuristics'));
      if (!res.bodyFlags || res.bodyFlags.length === 0) {
        panel.appendChild(el('p', { className: 'muted' }, 'No body heuristic flags matched.'));
      } else {
        res.bodyFlags.forEach(function (bf) {
          panel.appendChild(el('div', { className: 'finding-card sev-Medium' }, [
            el('strong', null, bf.ruleId),
            el('pre', { className: 'mono-block' }, bf.excerpt)
          ]));
        });
      }

      panel.appendChild(el('h3', null, 'Extracted Plain-Text Body (Inert, Escaped)'));
      panel.appendChild(el('pre', { className: 'mono-block' }, res.bodyView.textPreview || '(no plain text body)'));

      if (res.bodyView.htmlSourcePreview) {
        panel.appendChild(el('details', { className: 'finding-tech' }, [
          el('summary', null, 'View raw HTML source (escaped text only — never rendered)'),
          el('pre', { className: 'mono-block' }, res.bodyView.htmlSourcePreview)
        ]));
      }
    }

    function renderReportTab(res) {
      var panel = tabPanels['tab-report'];
      clearNode(panel);

      var statusNote = el('span', { className: 'muted' });

      var redactCheck = el('input', {
        type: 'checkbox',
        id: 'redact-recipients-chk',
        checked: redactRecipients,
        onChange: function (ev) {
          redactRecipients = Boolean(ev.target.checked);
          summaryBox.textContent = Exporter.buildTicketSummary(res, redactRecipients);
          statusNote.textContent = redactRecipients
            ? 'Recipient addresses redacted in exports.'
            : 'Recipient addresses included in exports.';
        }
      });

      var summaryBox = el('pre', { className: 'mono-block' }, Exporter.buildTicketSummary(res, redactRecipients));

      panel.appendChild(el('div', { className: 'filter-bar' }, [
        el('label', { className: 'inline-option', for: 'redact-recipients-chk' }, [
          redactCheck,
          el('span', null, 'Redact recipient addresses in exports (FR-10.5)')
        ]),
        statusNote
      ]));

      panel.appendChild(el('div', { className: 'export-actions' }, [
        el('button', {
          type: 'button',
          className: 'btn btn-primary btn-sm',
          onClick: async function () {
            var ok = await Dom.copyTextToClipboard(Exporter.buildTicketSummary(res, redactRecipients));
            statusNote.textContent = ok ? 'Ticket summary copied to clipboard.' : 'Clipboard permission denied.';
            announce(statusNote.textContent);
          }
        }, 'Copy Summary'),
        el('button', {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: function () {
            Dom.downloadLocalFile('phishing-analysis.json', Exporter.exportJson(res, redactRecipients), 'application/json');
            statusNote.textContent = 'Exported JSON report locally.';
          }
        }, 'Export JSON'),
        el('button', {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: function () {
            Dom.downloadLocalFile('iocs.csv', Exporter.exportIocsCsv(res, redactRecipients), 'text/csv');
            statusNote.textContent = 'Exported IOC list as CSV.';
          }
        }, 'Export IOCs (CSV)'),
        el('button', {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: function () {
            Dom.downloadLocalFile('iocs.txt', Exporter.exportIocsText(res, redactRecipients), 'text/plain');
            statusNote.textContent = 'Exported IOC list as text.';
          }
        }, 'Export IOCs (TXT)'),
        el('button', {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: function () {
            Dom.downloadLocalFile('phishing-report.html', Exporter.exportPrintableHtml(res, redactRecipients), 'text/html');
            statusNote.textContent = 'Downloaded printable HTML report.';
          }
        }, 'Download Printable HTML'),
        el('button', {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: function () {
            if (typeof window.print === 'function') window.print();
          }
        }, 'Print / Save PDF')
      ]));

      panel.appendChild(el('h3', null, 'Ticket / SOC Message Preview'));
      panel.appendChild(summaryBox);
    }

    function renderResults(res, durationMs) {
      currentResult = res;
      resultsSection.classList.remove('hidden');

      var scoreVal = res.score.value;
      var verdict = res.score.verdict;
      var circumference = 2 * Math.PI * 50; // ~314.16
      var dash = Math.round((scoreVal / 100) * circumference);

      gaugeArc.setAttribute('stroke-dasharray', dash + ' ' + Math.ceil(circumference));
      gaugeArc.setAttribute('class', 'gauge-arc verdict-' + verdict.toLowerCase());

      scoreValueEl.textContent = String(scoreVal);
      scoreMeter.setAttribute('aria-valuenow', String(scoreVal));
      scoreMeter.setAttribute('aria-valuetext', scoreVal + ' out of 100, ' + verdict + ' risk');

      var badgeCls = verdict === 'Critical' ? 'badge-critical' : verdict === 'High' ? 'badge-high' : verdict === 'Medium' ? 'badge-medium' : 'badge-low';
      verdictBadge.className = 'verdict-badge ' + badgeCls;
      verdictBadge.textContent = Dom.severityIcon(verdict) + ' ' + verdict + ' Risk';
      verdictGuidance.textContent = res.score.guidance;

      inputModeBadge.textContent = res.meta.inputType === 'headers-only' ? 'Headers-Only Mode' : 'Full Email Mode';
      analysisTimeBadge.textContent = durationMs + ' ms (' + (res.meta.sizeBytes / 1024).toFixed(1) + ' KB)';

      // Warnings banner
      if (res.meta.warnings && res.meta.warnings.length > 0) {
        clearNode(warningsBanner);
        warningsBanner.appendChild(el('strong', null, 'Parser notices: '));
        warningsBanner.appendChild(document.createTextNode(res.meta.warnings.join(' | ')));
        warningsBanner.classList.remove('hidden');
      } else {
        warningsBanner.classList.add('hidden');
      }

      // Top findings
      clearNode(topFindingsList);
      findingsCountBadge.textContent = res.findings.length + ' finding' + (res.findings.length === 1 ? '' : 's');
      if (res.findings.length === 0) {
        topFindingsList.appendChild(el('p', { className: 'muted' }, 'No suspicious indicators detected.'));
      } else {
        res.findings.forEach(function (f) {
          topFindingsList.appendChild(renderFindingCard(f));
        });
      }

      renderOverview(res);
      renderHeadersTab(res);
      renderDeliveryPathTab(res);
      renderAuthTab(res);
      renderUrlsTab(res);
      renderAttachmentsTab(res);
      renderBodyTab(res);
      renderReportTab(res);

      announce('Analysis complete. Risk score ' + scoreVal + ' out of 100, verdict ' + verdict + '.');
    }

    // Analyse action (NFR-U1: paste -> analyse -> read)
    analyseBtn.addEventListener('click', async function () {
      hideInputAlert();
      var text = rawTextarea.value || '';
      if (!text.trim()) {
        showInputAlert('error', 'Please paste a raw email/headers, upload a .eml/.txt file, or load a sample email first.');
        announce('No input provided.');
        return;
      }

      var sizeBytes = new TextEncoder().encode(text).length;
      if (sizeBytes > Config.limits.maxInputBytes) {
        showInputAlert('error', 'Pasted input exceeds the 10 MB limit.');
        return;
      }

      var delaySec = Number(delayThresholdInput.value);
      if (isNaN(delaySec) || delaySec < 1) delaySec = Config.limits.hopDelayThresholdSec;

      analyseBtn.disabled = true;
      analyseBtn.textContent = 'Analysing...';
      var t0 = performance.now();

      try {
        var result = await Analyzer.analyzeEmail(text, {
          sizeBytes: sizeBytes,
          hopDelayThresholdSec: delaySec
        });
        var elapsed = Math.max(1, Math.round(performance.now() - t0));
        renderResults(result, elapsed);
      } catch (err) {
        showInputAlert('error', 'Analysis failed safely: ' + (err && err.message ? err.message : 'unexpected error'));
        announce('Analysis error.');
      } finally {
        analyseBtn.disabled = false;
        analyseBtn.textContent = 'Analyse Email';
      }
    });
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
