(function (root) {
  'use strict';

  var NS = (root.PhishGuard = root.PhishGuard || {});

  /**
   * Central scoring, threshold, and indicator configuration object (FR-9.6).
   * Tuning weights, thresholds, or indicator lists here updates analysis behavior
   * without touching parser or UI code.
   */
  NS.CONFIG = {
    version: '1.0.0',

    limits: {
      maxInputBytes: 10 * 1024 * 1024, // 10 MB (FR-1.3)
      maxHeaderCount: 500,
      maxFieldLength: 32768, // NFR-S6 field length cap
      maxBodyScanChars: 512000, // Per-part scan cap to prevent ReDoS / slowdown
      maxUrlLength: 2048,
      longUrlThreshold: 120,
      encodedCharRatioThreshold: 0.15,
      excessiveSubdomainDepth: 4,
      hopDelayThresholdSec: 300, // Default 5 minutes (FR-3.3)
      futureDateGraceSec: 900, // 15 min clock skew allowance
      oldDateThresholdSec: 30 * 24 * 3600 // 30 days older than first Received
    },

    verdictThresholds: {
      lowMax: 29,
      mediumMax: 59,
      highMax: 84,
      criticalMin: 85
    },

    verdictGuidance: {
      Low: 'No strong indicators found. Stay cautious with unexpected requests.',
      Medium: 'Some suspicious traits. Verify the sender through another channel before acting.',
      High: 'Multiple phishing indicators. Do not click links or open attachments; report it.',
      Critical: 'Strong evidence of spoofing or malicious intent. Report to security immediately and delete.'
    },

    /**
     * Per-rule weights and metadata (Section 4.2, NFR-M2).
     * Each rule ID maps to its weight, severity, and whether it can repeat per item (with cap).
     */
    rules: {
      // Header rules
      'HDR-001': { weight: 8, maxTotal: 8, severity: 'Medium', name: 'Missing or malformed mandatory headers' },
      'HDR-002': { weight: 10, maxTotal: 10, severity: 'Medium', name: 'Implausible or future Date header' },
      'HOP-001': { weight: 4, maxTotal: 8, severity: 'Low', name: 'Excessive delay between mail hops' },
      'HOP-002': { weight: 12, maxTotal: 12, severity: 'Medium', name: 'Non-monotonic hop timestamps' },
      'HOP-003': { weight: 8, maxTotal: 8, severity: 'Medium', name: 'HELO/EHLO and reverse-DNS mismatch' },
      'HOP-004': { weight: 0, maxTotal: 0, severity: 'Info', name: 'Originating IP classification' },

      // Authentication rules
      'AUTH-001': { weight: 20, maxTotal: 20, severity: 'High', name: 'DMARC fail' },
      'AUTH-002': { weight: 15, maxTotal: 15, severity: 'High', name: 'SPF fail (hard)' },
      'AUTH-003': { weight: 8, maxTotal: 8, severity: 'Medium', name: 'SPF softfail or error' },
      'AUTH-004': { weight: 12, maxTotal: 12, severity: 'Medium', name: 'DKIM fail or misaligned' },
      'AUTH-005': { weight: 8, maxTotal: 8, severity: 'Medium', name: 'SPF domain misalignment' },
      'AUTH-006': { weight: 5, maxTotal: 5, severity: 'Low', name: 'Missing authentication results' },
      'AUTH-007': { weight: 10, maxTotal: 10, severity: 'Medium', name: 'Multiple Authentication-Results headers' },
      'AUTH-008': { weight: 0, maxTotal: 0, severity: 'Info', name: 'ARC chain status' },

      // Sender & domain identity rules
      'IDN-001': { weight: 12, maxTotal: 18, severity: 'Medium', name: 'From vs Reply-To/Return-Path/Sender domain mismatch' },
      'IDN-002': { weight: 18, maxTotal: 18, severity: 'High', name: 'Display name spoofs another email or brand' },
      'IDN-003': { weight: 20, maxTotal: 20, severity: 'High', name: 'Look-alike sender domain' },
      'IDN-004': { weight: 20, maxTotal: 20, severity: 'High', name: 'Mixed-script, homoglyph, or punycode sender domain' },
      'IDN-005': { weight: 12, maxTotal: 12, severity: 'Medium', name: 'Free-mail provider used for brand or corporate identity' },
      'IDN-006': { weight: 10, maxTotal: 10, severity: 'Medium', name: 'Suspicious or high-risk sender TLD' },
      'IDN-007': { weight: 10, maxTotal: 10, severity: 'Medium', name: 'Excessive subdomain depth or brand in subdomain' },

      // URL rules
      'URL-001': { weight: 18, maxTotal: 25, severity: 'High', name: 'Link text differs from href destination' },
      'URL-002': { weight: 12, maxTotal: 20, severity: 'Medium', name: 'URL uses IP address host' },
      'URL-003': { weight: 10, maxTotal: 16, severity: 'Medium', name: 'URL uses non-standard port, userinfo, or heavy encoding' },
      'URL-004': { weight: 8, maxTotal: 12, severity: 'Low', name: 'Known URL shortener' },
      'URL-005': { weight: 20, maxTotal: 25, severity: 'High', name: 'Look-alike or homoglyph URL host' },
      'URL-006': { weight: 8, maxTotal: 12, severity: 'Medium', name: 'Suspicious or high-risk URL TLD' },
      'URL-007': { weight: 0, maxTotal: 0, severity: 'Info', name: 'Security-gateway wrapped URL unwrapped' },

      // Attachment rules
      'ATT-001': { weight: 20, maxTotal: 30, severity: 'High', name: 'High-risk attachment extension' },
      'ATT-002': { weight: 25, maxTotal: 35, severity: 'High', name: 'Double extension or RTL override in filename' },
      'ATT-003': { weight: 15, maxTotal: 20, severity: 'Medium', name: 'Declared Content-Type mismatches filename extension' },

      // Body heuristic rules
      'BOD-001': { weight: 6, maxTotal: 10, severity: 'Low', name: 'Urgency or pressure language' },
      'BOD-002': { weight: 12, maxTotal: 18, severity: 'Medium', name: 'Credential, payment, gift card, or wire transfer request' },
      'BOD-003': { weight: 8, maxTotal: 8, severity: 'Low', name: 'Generic greeting combined with action request' },
      'BOD-004': { weight: 10, maxTotal: 15, severity: 'Medium', name: 'Hidden text, zero-width characters, or invisible styling' },
      'BOD-005': { weight: 15, maxTotal: 20, severity: 'High', name: 'Embedded HTML form or script' },
      'BOD-006': { weight: 4, maxTotal: 6, severity: 'Low', name: 'Remote images or tracking pixels' }
    },

    /**
     * Corroborating combinations (Section 4.2): strongly reinforcing signals add a bonus.
     */
    corroborationBonuses: [
      {
        id: 'CORR-001',
        title: 'Spoofed domain combined with authentication failure',
        requiresAll: [['IDN-003', 'IDN-004', 'IDN-002'], ['AUTH-001', 'AUTH-002', 'AUTH-004']],
        bonus: 25,
        severity: 'High',
        explanation: 'A deceptive sender identity or look-alike domain paired with failed email authentication strongly indicates active spoofing.',
        action: 'Do not interact with this message; report it to your security team immediately.'
      },
      {
        id: 'CORR-002',
        title: 'Credential/payment lure combined with deceptive or risky link',
        requiresAll: [['BOD-002'], ['URL-001', 'URL-002', 'URL-003', 'URL-005']],
        bonus: 20,
        severity: 'High',
        explanation: 'The message asks for credentials or payment details and contains a deceptive or suspicious link.',
        action: 'Never enter credentials or financial information from links in unsolicited emails.'
      },
      {
        id: 'CORR-003',
        title: 'Urgency pressure combined with credential/payment lure and mismatch',
        requiresAll: [['BOD-001'], ['BOD-002'], ['IDN-001', 'IDN-002', 'IDN-005']],
        bonus: 18,
        severity: 'High',
        explanation: 'Urgent language, sensitive requests, and sender identity mismatches match common Business Email Compromise (BEC) and phishing patterns.',
        action: 'Independently verify the request using a known trusted phone number or internal directory.'
      },
      {
        id: 'CORR-004',
        title: 'Suspicious authentication paired with high-risk attachment',
        requiresAll: [['AUTH-001', 'AUTH-002', 'AUTH-004', 'AUTH-006'], ['ATT-001', 'ATT-002']],
        bonus: 20,
        severity: 'High',
        explanation: 'Unauthenticated or failing mail carrying a dangerous attachment type is a common malware delivery pattern.',
        action: 'Do not open or extract the attachment; delete and report the email.'
      },
      {
        id: 'CORR-005',
        title: 'URL lure paired with hidden HTML obfuscation or embedded form',
        requiresAll: [['URL-001', 'URL-005', 'URL-004'], ['BOD-004', 'BOD-005']],
        bonus: 15,
        severity: 'High',
        explanation: 'HTML obfuscation or embedded forms alongside suspicious URLs indicate deliberate evasion of filters or credential harvesting.',
        action: 'Treat as malicious and report to IT security.'
      }
    ],

    /**
     * Built-in list of commonly impersonated brands and their legitimate domains (FR-5.3).
     */
    protectedBrands: [
      { brand: 'paypal', domains: ['paypal.com', 'paypal-communication.com'] },
      { brand: 'microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'office365.com', 'microsoftonline.com', 'sharepoint.com'] },
      { brand: 'apple', domains: ['apple.com', 'icloud.com'] },
      { brand: 'google', domains: ['google.com', 'gmail.com', 'accounts.google.com', 'youtube.com'] },
      { brand: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.in', 'aws.amazon.com'] },
      { brand: 'netflix', domains: ['netflix.com'] },
      { brand: 'chase', domains: ['chase.com', 'jpmorganchase.com'] },
      { brand: 'bankofamerica', domains: ['bankofamerica.com', 'bofa.com'] },
      { brand: 'wellsfargo', domains: ['wellsfargo.com'] },
      { brand: 'citibank', domains: ['citi.com', 'citibank.com'] },
      { brand: 'hsbc', domains: ['hsbc.com', 'hsbc.co.uk'] },
      { brand: 'barclays', domains: ['barclays.co.uk', 'barclays.com'] },
      { brand: 'fedex', domains: ['fedex.com'] },
      { brand: 'dhl', domains: ['dhl.com'] },
      { brand: 'ups', domains: ['ups.com'] },
      { brand: 'usps', domains: ['usps.com'] },
      { brand: 'dropbox', domains: ['dropbox.com'] },
      { brand: 'adobe', domains: ['adobe.com'] },
      { brand: 'docusign', domains: ['docusign.com', 'docusign.net'] },
      { brand: 'linkedin', domains: ['linkedin.com'] },
      { brand: 'facebook', domains: ['facebook.com', 'meta.com', 'fb.com'] },
      { brand: 'instagram', domains: ['instagram.com'] },
      { brand: 'whatsapp', domains: ['whatsapp.com'] },
      { brand: 'github', domains: ['github.com'] },
      { brand: 'cloudflare', domains: ['cloudflare.com'] },
      { brand: 'stripe', domains: ['stripe.com'] },
      { brand: 'zoom', domains: ['zoom.us', 'zoom.com'] },
      { brand: 'slack', domains: ['slack.com'] },
      { brand: 'okta', domains: ['okta.com'] },
      { brand: 'salesforce', domains: ['salesforce.com'] },
      { brand: 'intuit', domains: ['intuit.com', 'quickbooks.com'] },
      { brand: 'coinbase', domains: ['coinbase.com'] },
      { brand: 'binance', domains: ['binance.com'] },
      { brand: 'irs', domains: ['irs.gov'] },
      { brand: 'hmrc', domains: ['gov.uk'] },
      { brand: 'americanexpress', domains: ['americanexpress.com', 'amex.com'] }
    ],

    freeMailDomains: [
      'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'ymail.com',
      'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'aol.com',
      'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com',
      'mail.com', 'gmx.com', 'gmx.net', 'zoho.com', 'yandex.com', 'yandex.ru',
      'tutanota.com', 'tuta.io', 'fastmail.com', 'inbox.com', 'rediffmail.com'
    ],

    highRiskTlds: [
      'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click',
      'loan', 'work', 'cam', 'rest', 'icu', 'buzz', 'cfd', 'sbs', 'quest',
      'monster', 'bar', 'bid', 'country', 'kim', 'men', 'party', 'racing',
      'review', 'science', 'stream', 'trade', 'webcam', 'win', 'vip', 'shop',
      'support', 'live', 'online', 'site', 'club'
    ],

    urlShorteners: [
      'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'v.gd',
      'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc',
      's.id', 'bl.ink', 'soo.gd', 'cli.re', 'clck.ru', 'lnkd.in', 'db.tt',
      'qr.ae', 'adf.ly', 'bc.vc', 'j.mp', 't.ly', 'x.co', 'tr.im', 'snip.ly'
    ],

    highRiskExtensions: [
      'exe', 'scr', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'ps1', 'psm1',
      'bat', 'cmd', 'com', 'pif', 'msi', 'msp', 'iso', 'img', 'vhd', 'vhdx',
      'lnk', 'hta', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'html', 'htm',
      'svg', 'jar', 'apk', 'dll', 'cpl', 'reg', 'chm', 'application', 'gadget',
      'sct', 'shb', 'url', 'scf', 'inf'
    ],

    /**
     * Expected extensions for common MIME types to detect mismatches (FR-7.4).
     */
    mimeExtensionMap: {
      'application/pdf': ['pdf'],
      'text/plain': ['txt', 'log', 'csv'],
      'text/csv': ['csv', 'txt'],
      'text/html': ['html', 'htm'],
      'application/zip': ['zip'],
      'application/x-zip-compressed': ['zip'],
      'application/x-msdownload': ['exe', 'dll', 'scr', 'com'],
      'application/x-dosexec': ['exe', 'dll', 'scr'],
      'application/javascript': ['js', 'jse'],
      'text/javascript': ['js', 'jse'],
      'application/msword': ['doc', 'dot'],
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ['docx'],
      'application/vnd.ms-word.document.macroenabled.12': ['docm'],
      'application/vnd.ms-excel': ['xls', 'xlt'],
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['xlsx'],
      'application/vnd.ms-excel.sheet.macroenabled.12': ['xlsm'],
      'application/vnd.openxmlformats-officedocument.presentationml.presentation': ['pptx'],
      'image/png': ['png'],
      'image/jpeg': ['jpg', 'jpeg'],
      'image/gif': ['gif'],
      'image/svg+xml': ['svg']
    },

    /**
     * Multi-word / corporate role terms used to detect free-mail impersonation (FR-5.5).
     */
    corporateRoleKeywords: [
      'support', 'security', 'billing', 'accounts', 'payroll', 'finance',
      'hr', 'human resources', 'it helpdesk', 'helpdesk', 'admin', 'administrator',
      'service desk', 'customer service', 'fraud', 'compliance', 'legal',
      'ceo', 'cfo', 'cto', 'president', 'director', 'executive', 'department',
      'team', 'noreply', 'no-reply', 'notification', 'alert', 'verify'
    ]
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
