(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  /**
   * Safe DOM element builder (NFR-S3). Sets text via textContent only; never uses innerHTML.
   */
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        var v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === 'className') {
          node.className = v;
        } else if (k === 'textContent') {
          node.textContent = v;
        } else if (k === 'onClick' && typeof v === 'function') {
          node.addEventListener('click', v);
        } else if (k === 'onChange' && typeof v === 'function') {
          node.addEventListener('change', v);
        } else if (k === 'onInput' && typeof v === 'function') {
          node.addEventListener('input', v);
        } else if (v === true) {
          node.setAttribute(k, '');
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children !== undefined && children !== null) {
      var list = Array.isArray(children) ? children : [children];
      for (var c = 0; c < list.length; c++) {
        var child = list[c];
        if (child === null || child === undefined || child === false) continue;
        if (typeof child === 'string' || typeof child === 'number') {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function severityIcon(severity) {
    switch (severity) {
      case 'High':
      case 'Critical':
        return '[!]';
      case 'Medium':
        return '[▲]';
      case 'Low':
        return '[•]';
      default:
        return '[i]';
    }
  }

  function severityBadge(severity, textOverride) {
    var s = (severity || 'Info').toLowerCase();
    var cls = 'badge badge-' + (s === 'critical' ? 'critical' : s === 'high' ? 'high' : s === 'medium' ? 'medium' : s === 'low' ? 'low' : 'info');
    return el('span', { className: cls }, severityIcon(severity) + ' ' + (textOverride || severity));
  }

  async function copyTextToClipboard(text) {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_e) {
        // Fallback below
      }
    }
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'sr-only';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (_err) {
      return false;
    }
  }

  function downloadLocalFile(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType || 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.setAttribute('href', url);
    a.setAttribute('download', filename);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  NS.Dom = {
    el: el,
    clearNode: clearNode,
    severityIcon: severityIcon,
    severityBadge: severityBadge,
    copyTextToClipboard: copyTextToClipboard,
    downloadLocalFile: downloadLocalFile
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
