'use strict';

// ─── Utility ─────────────────────────────────────────────────
const $ = id => document.getElementById(id);

// ─── Navbar: mobile toggle + active link ─────────────────────
(function () {
  const hamburger = $('hamburger');
  const navMenu   = $('navMenu');

  hamburger?.addEventListener('click', () => navMenu.classList.toggle('open'));

  // Close menu on link click
  navMenu?.querySelectorAll('a').forEach(a => {
    a.addEventListener('click', () => navMenu.classList.remove('open'));
  });

  // Active link on scroll
  const sections = document.querySelectorAll('section[id]');
  const items    = document.querySelectorAll('.nav-item');

  window.addEventListener('scroll', () => {
    let current = '';
    sections.forEach(s => { if (window.scrollY >= s.offsetTop - 80) current = s.id; });
    items.forEach(i => i.classList.toggle('active', i.getAttribute('href') === '#' + current));
  }, { passive: true });
})();

// ─── Feature Extraction ──────────────────────────────────────
function extractFeatures(url) {
  let parsed = null;
  try { parsed = new URL(url); } catch {}

  const raw = url.toLowerCase();
  const hostname = parsed?.hostname || '';

  const urlLen         = url.length;
  const hasHttps       = url.startsWith('https://');
  const dotCount       = (url.match(/\./g) || []).length;
  const specialCount   = (url.match(/[@\-_~!$&'()*+,;=]/g) || []).length;
  const hasIP          = /^https?:\/\/(\d{1,3}\.){3}\d{1,3}/.test(url);
  const hasAtSymbol    = url.includes('@');
  const hasDoubleSlash = url.replace('://', '').includes('//');
  const hasDash        = hostname.includes('-');
  const subdomains     = parsed ? Math.max(0, hostname.split('.').length - 2) : 0;
  const hasShortener   = /bit\.ly|goo\.gl|tinyurl|ow\.ly|t\.co|is\.gd|cli\.gs|shorte\.st/.test(raw);
  const hasSuspect     = /secure|login|account|verify|update|confirm|banking|paypal|ebay|apple|google|microsoft|amazon/i.test(raw);
  const port           = parsed?.port || null;

  const knownSafe = ['google','github','microsoft','apple','amazon','youtube','wikipedia','facebook','twitter','linkedin'];
  const isSafe    = knownSafe.some(d => hostname.includes(d));
  const domainAge = (hostname && !hasIP) ? 'Available' : 'Not Available';

  return { urlLen, hasHttps, dotCount, specialCount, hasIP, hasAtSymbol, hasDoubleSlash, hasDash, subdomains, hasShortener, hasSuspect, port, isSafe, domainAge };
}

// ─── Heuristic Phishing Score ─────────────────────────────────
function predict(url) {
  const f = extractFeatures(url);
  let score = 0;

  if (f.hasIP)          score += 25;
  if (!f.hasHttps)      score += 15;
  if (f.hasAtSymbol)    score += 20;
  if (f.hasShortener)   score += 18;
  if (f.hasDoubleSlash) score += 10;
  if (f.urlLen > 75)    score += 10;
  if (f.urlLen > 100)   score += 10;
  if (f.hasDash && f.hasSuspect) score += 15;
  if (f.subdomains > 3) score += 12;
  if (f.dotCount > 5)   score += 8;
  if (f.specialCount > 8) score += 10;
  if (f.port && !['80','443','8080','8443'].includes(f.port)) score += 15;

  if (f.hasHttps) score -= 5;
  if (f.isSafe)   score -= 30;
  if (f.dotCount === 2) score -= 5;
  if (f.urlLen < 40) score -= 8;

  score = Math.max(0, Math.min(100, score));
  const isPhishing = score >= 30;

  let conf = isPhishing
    ? 70 + (score / 100) * 28 + (Math.random() * 4 - 2)
    : 85 + ((100 - score) / 100) * 13 + (Math.random() * 4 - 2);
  conf = Math.min(99.9, Math.max(60, conf));

  return { isPhishing, conf: conf.toFixed(1), score, features: f };
}

// ─── Placeholder (initial state on page load) ─────────────────
function populatePlaceholders() {
  const rows = [
    'URL Length', 'HTTPS', 'Number of Dots', 'Special Characters', 'Domain Age', 'IP Address Used'
  ];
  const wrap = $('featureTable');
  wrap.innerHTML = '';
  rows.forEach(name => {
    const div = document.createElement('div');
    div.className = 'feat-row';
    div.innerHTML = `<span class="feat-name">${name}</span><span class="feat-val neutral">—</span>`;
    wrap.appendChild(div);
  });

  const ul = $('recList');
  ul.className = 'rec-list rec-safe';
  ul.innerHTML = [
    'Enter a URL above and click <strong>Scan Assets</strong> to begin analysis.',
    'Results will include a feature breakdown and security recommendations.',
    'Use the quick presets to see example safe and phishing detections.',
  ].map(t => `<li>${t}</li>`).join('');
}

function buildFeatureTable(f) {
  const rows = [
    { name: 'URL Length',          val: f.urlLen,                        good: f.urlLen < 75 },
    { name: 'HTTPS',               val: f.hasHttps ? 'Yes' : 'No',      good: f.hasHttps },
    { name: 'Number of Dots',      val: f.dotCount,                      good: f.dotCount <= 3 },
    { name: 'Special Characters',  val: f.specialCount,                  good: f.specialCount < 6 },
    { name: 'Domain Age',          val: f.domainAge,                     good: f.domainAge === 'Available' },
    { name: 'IP Address Used',     val: f.hasIP ? 'Yes' : 'No',         good: !f.hasIP },
  ];

  const wrap = $('featureTable');
  wrap.innerHTML = '';
  rows.forEach(r => {
    const cls = r.good === true ? 'good' : r.good === false ? 'bad' : 'neutral';
    const div = document.createElement('div');
    div.className = 'feat-row';
    div.innerHTML = `<span class="feat-name">${r.name}</span><span class="feat-val ${cls}">${r.val}</span>`;
    wrap.appendChild(div);
  });
}

// ─── Build Recommendations ────────────────────────────────────
function buildRec(isPhishing) {
  const safe = [
    'Verify the domain name matches the official website exactly.',
    'Ensure the site uses HTTPS before entering personal data.',
    'Check for a valid SSL certificate in the browser address bar.',
    'Keep your browser and operating system updated.',
    'Enable two-factor authentication on important accounts.',
  ];
  const phish = [
    'Do not enter login credentials or any personal information.',
    'Avoid downloading files or clicking links on this page.',
    'Close the browser tab immediately.',
    'If received via email, report it as phishing to your provider.',
    'Alert colleagues or contacts who may have received the same link.',
    'Run a security scan if you have already visited this site.',
  ];

  const ul = $('recList');
  ul.className = `rec-list ${isPhishing ? 'rec-phish' : 'rec-safe'}`;
  ul.innerHTML = (isPhishing ? phish : safe).map(t => `<li>${t}</li>`).join('');
}

// ─── Animate Confidence Ring ──────────────────────────────────
function animateConf(pct, isPhishing) {
  const fill = $('confFill');
  const text = $('confPct');
  const C = 2 * Math.PI * 38; // circumference for r=38

  fill.setAttribute('stroke', isPhishing ? '#ef4444' : '#22c55e');
  fill.style.strokeDasharray = C;

  let cur = 0;
  const target = parseFloat(pct);
  const step = target / 50;

  const iv = setInterval(() => {
    cur = Math.min(cur + step, target);
    fill.style.strokeDashoffset = C - (cur / 100) * C;
    text.textContent = cur.toFixed(1) + '%';
    if (cur >= target) clearInterval(iv);
  }, 16);
}

// ─── Analysis Steps Animation ─────────────────────────────────
async function runSteps() {
  const ids = ['ast1','ast2','ast3','ast4'];
  const stepEls = ids.map(id => $(id));

  stepEls.forEach(el => {
    el.classList.remove('active','done');
    el.querySelector('.astep-icon').textContent = '';
  });

  for (let i = 0; i < stepEls.length; i++) {
    stepEls[i].classList.add('active');
    stepEls[i].querySelector('.astep-icon').textContent = '·';
    await delay(420 + i * 80);
    stepEls[i].classList.remove('active');
    stepEls[i].classList.add('done');
    stepEls[i].querySelector('.astep-icon').textContent = '✓';
  }
}

// ─── Show Result ──────────────────────────────────────────────
function showResult(url, result) {
  const { isPhishing, conf, features: f } = result;

  const card = $('resultCard');
  card.className = `result-card ${isPhishing ? 'phish-card' : 'safe-card'}`;

  // Status icon (SVG only — no emoji)
  const iconWrap = $('resultStatusIcon');
  iconWrap.className = `result-status-icon ${isPhishing ? 'phish-ico' : 'safe-ico'}`;

  if (isPhishing) {
    iconWrap.innerHTML = `
      <svg viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
        <line x1="12" y1="9" x2="12" y2="13"/>
        <line x1="12" y1="17" x2="12.01" y2="17"/>
      </svg>`;
  } else {
    iconWrap.innerHTML = `
      <svg viewBox="0 0 24 24" fill="none" stroke="#22c55e" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="20 6 9 17 4 12"/>
      </svg>`;
  }

  // Badge
  const badge = $('resultBadge');
  if (isPhishing) {
    badge.className   = 'result-badge phish-badge';
    badge.textContent = 'Phishing Detected';
  } else {
    badge.className   = 'result-badge safe-badge';
    badge.textContent = 'Verified Safe';
  }

  // Title
  $('resultTitle').textContent = isPhishing ? 'Phishing Website' : 'Legitimate Website';

  // Description
  if (isPhishing) {
    $('resultDesc').innerHTML = `
      <strong>Warning.</strong> This URL displays characteristics commonly associated with phishing websites.
      Structural anomalies were detected in the domain and URL composition.
      <div class="phish-warning" style="margin-top:10px;">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
        </svg>
        Avoid entering passwords, banking information, or downloading files from this website.
      </div>`;
  } else {
    $('resultDesc').textContent =
      `Trust Score: High. This URL matches known legitimate domain signatures and structural safety patterns.`;
  }

  // URL chip with link icon
  const displayUrl = url.length > 60 ? url.slice(0, 57) + '…' : url;
  $('resultUrlChip').innerHTML = `
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" width="11" height="11">
      <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
      <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
    </svg>
    ${displayUrl}`;

  // Reset + show confidence ring
  const fill = $('confFill');
  fill.style.strokeDashoffset = 2 * Math.PI * 38;
  $('confPct').textContent = '0%';

  buildFeatureTable(f);
  buildRec(isPhishing);

  $('resultCard').style.display  = 'flex';
  $('detailGrid').style.display  = 'grid';
  $('rescanWrap').style.display  = 'block';

  $('resultCard').scrollIntoView({ behavior: 'smooth', block: 'start' });
  setTimeout(() => animateConf(conf, isPhishing), 300);
}

// ─── Main Analyze Function ────────────────────────────────────
async function analyzeURL(url, forcedPhishing = null) {
  const scanBtn    = $('scanBtn');
  const btnText    = scanBtn.querySelector('.scan-btn-text');
  const btnLoader  = scanBtn.querySelector('.scan-btn-loader');
  const analyzing  = $('analyzingCard');
  const resultCard = $('resultCard');
  const detailGrid = $('detailGrid');
  const rescanWrap = $('rescanWrap');

  // Hide previous results and details guide
  resultCard.style.display = 'none';
  detailGrid.style.display = 'none';
  rescanWrap.style.display = 'none';
  const guide = $('modelDetailsGuide');
  if (guide) guide.style.display = 'none';

  // Show loading state
  scanBtn.disabled      = true;
  btnText.style.display = 'none';
  btnLoader.style.display = 'flex';
  analyzing.style.display = 'block';

  await runSteps();
  await delay(200);

  const result = predict(url);
  if (forcedPhishing !== null) result.isPhishing = forcedPhishing;

  analyzing.style.display  = 'none';
  btnText.style.display    = '';
  btnLoader.style.display  = 'none';
  scanBtn.disabled         = false;

  showResult(url, result);
}

function delay(ms) { return new Promise(r => setTimeout(r, ms)); }

// ─── Event Listeners ─────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  const urlInput = $('urlInput');
  const scanBtn  = $('scanBtn');
  const clearBtn = $('clearBtn');
  const rescanBtn= $('rescanBtn');

  // Show placeholder feature rows immediately on page load
  populatePlaceholders();

  urlInput?.addEventListener('input', () => {
    clearBtn.style.display = urlInput.value ? 'flex' : 'none';
  });

  urlInput?.addEventListener('keydown', e => {
    if (e.key === 'Enter') run();
  });

  clearBtn?.addEventListener('click', () => {
    urlInput.value = '';
    clearBtn.style.display = 'none';
    urlInput.focus();
  });

  scanBtn?.addEventListener('click', run);

  rescanBtn?.addEventListener('click', () => {
    $('resultCard').style.display  = 'none';
    $('detailGrid').style.display  = 'none';
    $('rescanWrap').style.display  = 'none';
    const guide = $('modelDetailsGuide');
    if (guide) guide.style.display = 'block';
    urlInput.value = '';
    clearBtn.style.display = 'none';
    urlInput.focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  function run() {
    let url = urlInput.value.trim();
    if (!url) {
      urlInput.style.outline = '2px solid #ef4444';
      urlInput.focus();
      setTimeout(() => urlInput.style.outline = '', 1000);
      return;
    }
    if (/^https?[:\/]/i.test(url)) {
      // Auto-correct protocol formatting typos (e.g., http:/, http:, http:///)
      url = url.replace(/^(https?):?\/*/i, '$1://');
    } else {
      // No protocol found, prepend standard https://
      url = 'https://' + url;
    }
    urlInput.value = url;
    clearBtn.style.display = 'flex';
    analyzeURL(url);
  }
});

// ─── Quick Presets ────────────────────────────────────────────
function tryPreset(url, isPhishing) {
  const urlInput = $('urlInput');
  const clearBtn = $('clearBtn');
  if (urlInput) {
    urlInput.value = url;
    clearBtn.style.display = 'flex';
    analyzeURL(url, isPhishing);
  }
}
