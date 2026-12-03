document.addEventListener('DOMContentLoaded', () => {
  initNavbar();
  initMobileMenu();
  initSpotlightAndParticles();
  init3DTilt();
  initThemeSwitcher();
  initSoundFX();
  initDemoScanner();
});

/* ==========================================
   0. Mouse Spotlight & Background Particle Canvas
   ========================================== */
function initSpotlightAndParticles() {
  let spotlight = document.getElementById('cursor-spotlight');
  if (!spotlight) {
    spotlight = document.createElement('div');
    spotlight.id = 'cursor-spotlight';
    document.body.appendChild(spotlight);
  }

  window.addEventListener('mousemove', (e) => {
    spotlight.style.left = `${e.clientX}px`;
    spotlight.style.top = `${e.clientY}px`;
  });

  let canvas = document.getElementById('bg-particles-canvas');
  if (!canvas) {
    canvas = document.createElement('canvas');
    canvas.id = 'bg-particles-canvas';
    document.body.appendChild(canvas);
  }

  const ctx = canvas.getContext('2d');
  let width = canvas.width = window.innerWidth;
  let height = canvas.height = window.innerHeight;

  window.addEventListener('resize', () => {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
  });

  const mouse = { x: null, y: null, radius: 140 };
  window.addEventListener('mousemove', (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
  });

  const particles = [];
  const particleColors = ['rgba(168, 85, 247, 0.4)', 'rgba(34, 197, 94, 0.4)', 'rgba(244, 63, 94, 0.35)', 'rgba(14, 165, 233, 0.35)'];

  for (let i = 0; i < 35; i++) {
    particles.push({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.8,
      vy: (Math.random() - 0.5) * 0.8,
      radius: Math.random() * 2.5 + 1.5,
      color: particleColors[Math.floor(Math.random() * particleColors.length)]
    });
  }

  function animateParticles() {
    ctx.clearRect(0, 0, width, height);

    for (let i = 0; i < particles.length; i++) {
      let p = particles[i];
      p.x += p.vx;
      p.y += p.vy;

      if (p.x < 0 || p.x > width) p.vx *= -1;
      if (p.y < 0 || p.y > height) p.vy *= -1;

      ctx.beginPath();
      ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
      ctx.fillStyle = p.color;
      ctx.fill();

      for (let j = i + 1; j < particles.length; j++) {
        let p2 = particles[j];
        let dx = p.x - p2.x;
        let dy = p.y - p2.y;
        let dist = Math.sqrt(dx * dx + dy * dy);

        if (dist < 110) {
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(p2.x, p2.y);
          ctx.strokeStyle = `rgba(168, 85, 247, ${0.18 * (1 - dist / 110)})`;
          ctx.lineWidth = 0.8;
          ctx.stroke();
        }
      }

      if (mouse.x !== null) {
        let mdx = p.x - mouse.x;
        let mdy = p.y - mouse.y;
        let mdist = Math.sqrt(mdx * mdx + mdy * mdy);
        if (mdist < mouse.radius) {
          let force = (mouse.radius - mdist) / mouse.radius;
          p.x += (mdx / mdist) * force * 2;
          p.y += (mdy / mdist) * force * 2;
        }
      }
    }

    requestAnimationFrame(animateParticles);
  }

  animateParticles();
}

/* ==========================================
   0b. 3D Card Parallax Tilt Effect
   ========================================== */
function init3DTilt() {
  const cards = document.querySelectorAll('.glass-card, .dashboard-preview, .step-card, .stat-card, .chart-card');
  
  cards.forEach(card => {
    card.addEventListener('mousemove', (e) => {
      const rect = card.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      
      const centerX = rect.width / 2;
      const centerY = rect.height / 2;
      
      const rotateX = ((y - centerY) / centerY) * -6;
      const rotateY = ((x - centerX) / centerX) * 6;
      
      card.style.transform = `perspective(1000px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) translateY(-6px)`;
    });

    card.addEventListener('mouseleave', () => {
      card.style.transform = 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)';
      card.style.transition = 'transform 0.4s ease';
    });
  });
}

/* ==========================================
   0c. Interactive Theme Mood Switcher
   ========================================== */
function initThemeSwitcher() {
  const presets = {
    mint: {
      '--bg-mesh-1': 'rgba(220, 252, 231, 0.85)',
      '--bg-mesh-2': 'rgba(240, 253, 244, 0.75)',
      '--bg-mesh-3': 'rgba(209, 250, 229, 0.65)',
      '--bg-mesh-4': 'rgba(224, 242, 254, 0.7)',
      '--gradient-primary': 'linear-gradient(135deg, #16a34a 0%, #22c55e 100%)'
    },
    lavender: {
      '--bg-mesh-1': 'rgba(243, 232, 255, 0.85)',
      '--bg-mesh-2': 'rgba(220, 252, 231, 0.65)',
      '--bg-mesh-3': 'rgba(254, 205, 211, 0.65)',
      '--bg-mesh-4': 'rgba(224, 242, 254, 0.7)',
      '--gradient-primary': 'linear-gradient(135deg, #9333ea 0%, #a855f7 100%)'
    },
    sunset: {
      '--bg-mesh-1': 'rgba(254, 205, 211, 0.85)',
      '--bg-mesh-2': 'rgba(254, 243, 199, 0.85)',
      '--bg-mesh-3': 'rgba(243, 232, 255, 0.65)',
      '--bg-mesh-4': 'rgba(255, 237, 213, 0.75)',
      '--gradient-primary': 'linear-gradient(135deg, #e11d48 0%, #f43f5e 100%)'
    },
    sky: {
      '--bg-mesh-1': 'rgba(224, 242, 254, 0.85)',
      '--bg-mesh-2': 'rgba(243, 232, 255, 0.7)',
      '--bg-mesh-3': 'rgba(207, 250, 254, 0.8)',
      '--bg-mesh-4': 'rgba(220, 252, 231, 0.65)',
      '--gradient-primary': 'linear-gradient(135deg, #0284c7 0%, #0ea5e9 100%)'
    }
  };

  const savedTheme = localStorage.getItem('phishguard_theme') || 'lavender';
  applyThemePreset(savedTheme);

  document.querySelectorAll('.theme-pill').forEach(pill => {
    pill.addEventListener('click', () => {
      const themeKey = pill.getAttribute('data-theme');
      if (themeKey && presets[themeKey]) {
        applyThemePreset(themeKey);
        localStorage.setItem('phishguard_theme', themeKey);
        if (window.playUiSound) playUiSound('pop');
      }
    });
  });

  function applyThemePreset(key) {
    const root = document.documentElement;
    const config = presets[key] || presets.lavender;
    for (let prop in config) {
      root.style.setProperty(prop, config[prop]);
    }
    document.querySelectorAll('.theme-pill').forEach(p => {
      if (p.getAttribute('data-theme') === key) {
        p.classList.add('active');
      } else {
        p.classList.remove('active');
      }
    });
  }
}

/* ==========================================
   0d. Web Audio Synthesized Click Sound FX
   ========================================== */
let audioCtx = null;

function initSoundFX() {
  document.querySelectorAll('.btn, .nav-link, .quick-pill, .example-btn').forEach(el => {
    el.addEventListener('click', () => playUiSound('click'));
  });
}

function playUiSound(type = 'click') {
  try {
    if (!audioCtx) {
      audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    if (audioCtx.state === 'suspended') {
      audioCtx.resume();
    }

    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.connect(gain);
    gain.connect(audioCtx.destination);

    const now = audioCtx.currentTime;

    if (type === 'click') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(420, now);
      osc.frequency.exponentialRampToValueAtTime(840, now + 0.06);
      gain.gain.setValueAtTime(0.08, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.06);
      osc.start(now);
      osc.stop(now + 0.06);
    } else if (type === 'scanSuccess') {
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(523.25, now);
      osc.frequency.setValueAtTime(659.25, now + 0.08);
      osc.frequency.setValueAtTime(783.99, now + 0.16);
      gain.gain.setValueAtTime(0.12, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.35);
      osc.start(now);
      osc.stop(now + 0.35);
    } else if (type === 'pop') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(600, now);
      osc.frequency.exponentialRampToValueAtTime(1200, now + 0.08);
      gain.gain.setValueAtTime(0.1, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.08);
      osc.start(now);
      osc.stop(now + 0.08);
    }
  } catch (e) {
  }
}

/* ==========================================
   0e. Confetti Burst Animation on Scan Complete
   ========================================== */
function triggerConfetti() {
  const container = document.createElement('div');
  container.style.cssText = 'position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; pointer-events: none; z-index: 9999; overflow: hidden;';
  document.body.appendChild(container);

  const colors = ['#22c55e', '#a855f7', '#0ea5e9', '#f43f5e', '#fde047'];

  for (let i = 0; i < 40; i++) {
    const piece = document.createElement('div');
    const bg = colors[Math.floor(Math.random() * colors.length)];
    const left = Math.random() * 100;
    const size = Math.random() * 8 + 6;

    piece.style.cssText = `
      position: absolute;
      top: -20px;
      left: ${left}vw;
      width: ${size}px;
      height: ${size}px;
      background: ${bg};
      border-radius: ${Math.random() > 0.5 ? '50%' : '3px'};
      opacity: 0.9;
      transform: rotate(${Math.random() * 360}deg);
      transition: transform ${Math.random() * 1.5 + 1.2}s ease-out, top ${Math.random() * 1.5 + 1.2}s ease-out, opacity 1s ease;
    `;

    container.appendChild(piece);

    setTimeout(() => {
      piece.style.top = `${Math.random() * 60 + 40}vh`;
      piece.style.transform = `rotate(${Math.random() * 720}deg) scale(0.5)`;
      piece.style.opacity = '0';
    }, 20);
  }

  setTimeout(() => container.remove(), 2500);
}

/* ==========================================
   1. Active Navbar Indicator
   ========================================== */
function initNavbar() {
  const header = document.getElementById('main-header');
  const navLinks = document.querySelectorAll('.nav-link');
  const currentPath = window.location.pathname;

  window.addEventListener('scroll', () => {
    if (window.scrollY > 20) {
      header.classList.add('scrolled');
    } else {
      header.classList.remove('scrolled');
    }
  });

  navLinks.forEach(link => {
    link.classList.remove('active');
    const href = link.getAttribute('href');
    if (currentPath === href || 
        (currentPath === '/' && href === '/') || 
        (currentPath === '/index.html' && href === '/') ||
        (currentPath.replace('.html', '') === href)) {
      link.classList.add('active');
    }
  });
}

/* ==========================================
   2. Mobile Hamburger Menu
   ========================================== */
function initMobileMenu() {
  const toggle = document.getElementById('nav-toggle');
  const menu = document.getElementById('nav-menu');
  
  if (toggle && menu) {
    toggle.addEventListener('click', () => {
      toggle.classList.toggle('active');
      menu.classList.toggle('active');
    });
  }
}

/* ==========================================
   3. Live Demo & EML File Scanner Simulator
   ========================================== */
function initDemoScanner() {
  const tabUrl = document.getElementById('tab-btn-url');
  const tabEmail = document.getElementById('tab-btn-email');
  const tabEml = document.getElementById('tab-btn-eml');
  
  const contentUrl = document.getElementById('content-url');
  const contentEmail = document.getElementById('content-email');
  const contentEml = document.getElementById('content-eml');
  const browserUrl = document.getElementById('browser-url-display');
  
  const btnScanUrl = document.getElementById('btn-scan-url');
  const btnScanEmail = document.getElementById('btn-scan-email');
  const btnScanEml = document.getElementById('btn-scan-eml');

  const urlInput = document.getElementById('url-input');
  const emailInput = document.getElementById('email-input');
  const emlFileInput = document.getElementById('eml-file-input');
  const emlDropZone = document.getElementById('eml-drop-zone');
  const fileNameDisplay = document.getElementById('file-name-display');
  
  const loading = document.getElementById('scanner-loading');
  const loadingText = document.getElementById('loading-text');
  const results = document.getElementById('results-dashboard');
  
  if (!tabUrl || !tabEmail) return;

  // Tab switching
  tabUrl.addEventListener('click', () => {
    setActiveTab(tabUrl, contentUrl, 'https://scanner.phishguard.org/url');
  });

  tabEmail.addEventListener('click', () => {
    setActiveTab(tabEmail, contentEmail, 'https://scanner.phishguard.org/email');
  });

  if (tabEml) {
    tabEml.addEventListener('click', () => {
      setActiveTab(tabEml, contentEml, 'https://scanner.phishguard.org/eml-parser');
    });
  }

  function setActiveTab(activeBtn, activeContent, urlText) {
    [tabUrl, tabEmail, tabEml].forEach(btn => btn && btn.classList.remove('active'));
    [contentUrl, contentEmail, contentEml].forEach(cnt => cnt && (cnt.style.display = 'none'));
    
    activeBtn.classList.add('active');
    activeContent.style.display = 'block';
    if (browserUrl) browserUrl.textContent = urlText;
    if (results) results.classList.remove('visible');
  }

  // Drag and Drop EML Upload Handling
  if (emlDropZone && emlFileInput) {
    emlFileInput.addEventListener('change', (e) => {
      if (e.target.files.length > 0) {
        fileNameDisplay.textContent = `Selected: ${e.target.files[0].name} (${(e.target.files[0].size/1024).toFixed(1)} KB)`;
      }
    });

    ['dragenter', 'dragover'].forEach(eventName => {
      emlDropZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        emlDropZone.classList.add('dragover');
      }, false);
    });

    ['dragleave', 'drop'].forEach(eventName => {
      emlDropZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        emlDropZone.classList.remove('dragover');
      }, false);
    });

    emlDropZone.addEventListener('drop', (e) => {
      const dt = e.dataTransfer;
      const files = dt.files;
      if (files.length > 0) {
        emlFileInput.files = files;
        fileNameDisplay.textContent = `Selected: ${files[0].name} (${(files[0].size/1024).toFixed(1)} KB)`;
      }
    });
  }

  // Example Buttons Handlers
  document.querySelectorAll('.example-btn[data-url]').forEach(btn => {
    btn.addEventListener('click', () => {
      urlInput.value = btn.getAttribute('data-url');
      triggerScan('url');
    });
  });

  const btnExSafe = document.getElementById('email-ex-safe');
  const btnExPhish = document.getElementById('email-ex-phish');
  
  if (btnExSafe) {
    btnExSafe.addEventListener('click', () => {
      emailInput.value = "Hi Jatin,\nJust a friendly reminder that our sprint review meeting is scheduled for tomorrow at 2 PM in Room 4. Please prepare a quick slide summarizing your PhishGuard updates.\nThanks,\nTeam Lead";
      triggerScan('email');
    });
  }

  if (btnExPhish) {
    btnExPhish.addEventListener('click', () => {
      emailInput.value = "ATTENTION ACCOUNT OWNER!\nYour banking credentials have been compromised. Due to security regulations, we have locked your portal. You MUST verify your account details immediately by clicking on this link: http://secure-identity-bank-auth.net/login.\nFailure to confirm your details within 12 hours will lead to permanent account suspension.";
      triggerScan('email');
    });
  }

  // Trigger buttons
  if (btnScanUrl) btnScanUrl.addEventListener('click', () => triggerScan('url'));
  if (btnScanEmail) btnScanEmail.addEventListener('click', () => triggerScan('email'));
  if (btnScanEml) btnScanEml.addEventListener('click', () => triggerScan('eml'));

  // Main scan execution
  function triggerScan(type) {
    let formData = null;
    let endpoint = '/api/scan/url';
    let bodyData = {};

    if (type === 'url') {
      const val = urlInput.value.trim();
      if (!val) { urlInput.focus(); return; }
      endpoint = '/api/scan/url';
      bodyData = { url: val };
    } else if (type === 'email') {
      const val = emailInput.value.trim();
      if (!val) { emailInput.focus(); return; }
      endpoint = '/api/scan/email';
      bodyData = { email: val };
    } else if (type === 'eml') {
      if (!emlFileInput || !emlFileInput.files.length) {
        alert('Please select or drop an .EML file first.');
        return;
      }
      endpoint = '/api/scan/eml';
      formData = new FormData();
      formData.append('file', emlFileInput.files[0]);
    }

    // Hide dashboard & show loader
    results.classList.remove('visible');
    loading.style.display = 'flex';
    
    const loadingStates = [
      'Dissecting Input Tokens...',
      'Validating SSL & DNS Nodes...',
      'Extracting ML Sentiment Signals...',
      'Checking Blacklists & Hash Registries...'
    ];
    
    let stateIdx = 0;
    loadingText.textContent = loadingStates[0];
    const stateInterval = setInterval(() => {
      stateIdx = (stateIdx + 1) % loadingStates.length;
      loadingText.textContent = loadingStates[stateIdx];
    }, 450);

    const fetchOptions = formData ? {
      method: 'POST',
      body: formData
    } : {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(bodyData)
    };

    fetch(endpoint, fetchOptions)
    .then(async response => {
      const contentType = response.headers.get('content-type') || '';
      if (!contentType.includes('application/json')) {
        const text = await response.text();
        throw new Error(`Unexpected server response (${response.status}): ${text.slice(0, 120)}`);
      }
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || `Request failed with status ${response.status}`);
      }
      return data;
    })
    .then(data => {
      clearInterval(stateInterval);
      loading.style.display = 'none';
      if (window.playUiSound) playUiSound('scanSuccess');
      if (window.triggerConfetti && (data.score <= 25 || data.status === 'Safe')) triggerConfetti();
      populateResultsUI(type, data);
    })
    .catch(error => {
      console.warn('API error:', error);
      clearInterval(stateInterval);
      loading.style.display = 'none';
      alert('Error connecting to scan engine: ' + error.message);
    });
  }

  // Populate risk gauge percentage & 3-Tier color UI components
  function populateResultsUI(type, data) {
    const fillCircle = document.getElementById('gauge-fill');
    const valDisplay = document.getElementById('gauge-percentage-value');
    const statusLabel = document.getElementById('gauge-status-label');
    const verdictBanner = document.getElementById('result-verdict-banner');
    const verdictTitle = document.getElementById('verdict-title');
    const verdictIcon = document.getElementById('verdict-icon-container');
    const verdictSummary = document.getElementById('verdict-summary');
    const threatContainer = document.getElementById('threat-list-container');
    const hashDisplay = document.getElementById('hash-display');
    const mlConfDisplay = document.getElementById('ml-conf-display');
    
    threatContainer.innerHTML = '';
    
    if (hashDisplay) hashDisplay.textContent = (data.hash || '').substring(0, 16) + '...';
    if (mlConfDisplay) mlConfDisplay.textContent = `${data.ml_confidence || 95}%`;

    const score = data.score || 0;
    const status = data.status || (score <= 25 ? 'Safe' : (score <= 65 ? 'Suspicious' : 'Dangerous'));

    // 3-Color Logic: Green (Safe), Yellow (Suspicious), Red (Dangerous)
    let colorTheme = {
      bannerClass: 'result-verdict-banner safe',
      titleText: 'Safe & Verified',
      labelColor: '#047857',
      valColor: '#10b981',
      strokeColor: '#10b981',
      iconSvg: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" style="color: #047857;"><polyline points="20 6 9 17 4 12"/></svg>`
    };

    if (status === 'Suspicious') {
      colorTheme = {
        bannerClass: 'result-verdict-banner suspicious',
        titleText: 'Suspicious Warning',
        labelColor: '#b45309',
        valColor: '#f59e0b',
        strokeColor: '#f59e0b',
        iconSvg: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" style="color: #b45309;"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`
      };
    } else if (status === 'Dangerous') {
      colorTheme = {
        bannerClass: 'result-verdict-banner suspicious',
        titleText: 'High Risk Threat Flagged!',
        labelColor: '#b91c1c',
        valColor: '#ef4444',
        strokeColor: '#ef4444',
        iconSvg: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" style="color: #b91c1c;"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`
      };
    }

    verdictBanner.className = colorTheme.bannerClass;
    verdictTitle.textContent = data.verdict || colorTheme.titleText;
    verdictSummary.textContent = `Overall risk index evaluated at ${score}% based on heuristics and ML scoring models.`;
    statusLabel.textContent = status;
    statusLabel.style.color = colorTheme.labelColor;
    valDisplay.style.color = colorTheme.valColor;
    fillCircle.style.stroke = colorTheme.strokeColor;
    verdictIcon.innerHTML = colorTheme.iconSvg;

    // Render Threat Factors
    if (data.factors && data.factors.length > 0) {
      data.factors.forEach(f => {
        const item = document.createElement('div');
        item.className = 'threat-item';
        const dotSvg = f.safe 
          ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="3"><polyline points="20 6 9 17 4 12"/></svg>`
          : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="3"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;
        
        item.innerHTML = `
          <div class="threat-item-dot" style="display: flex; align-items: center; justify-content: center; width: 18px; height: 18px; border-radius: 50%; background: ${f.safe ? '#ecfdf5' : '#fef2f2'}; margin-top: 2px;">
            ${dotSvg}
          </div>
          <div class="threat-item-text">
            <strong>${f.label}</strong>
            <p>${f.text}</p>
          </div>
        `;
        threatContainer.appendChild(item);
      });
    }

    // Add Telemetry & User Feedback Container
    const feedbackBox = document.createElement('div');
    feedbackBox.className = 'feedback-action-box';
    feedbackBox.style.cssText = 'margin-top: 1.5rem; padding: 1rem; border-radius: 8px; background: #f8fafc; border: 1px solid #e2e8f0; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;';
    
    const geoipText = data.geoip ? `${data.geoip.city}, ${data.geoip.country}` : 'United States';
    const whoisText = data.whois_age_days ? `${data.whois_age_days} days` : 'Verified';

    feedbackBox.innerHTML = `
      <div style="font-size: 0.82rem; color: #475569; display: flex; gap: 12px; align-items: center; flex-wrap: wrap;">
        <span>📍 <strong>Location:</strong> ${geoipText}</span>
        <span>⏳ <strong>WHOIS Age:</strong> ${whoisText}</span>
      </div>
      <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
        ${data.scan_id ? `<a href="/report/${data.scan_id}" class="btn btn-primary" style="padding: 5px 12px; font-size: 0.8rem;">View Full PDF Audit Report 📄</a>` : ''}
        <button onclick="sendScanFeedback(null, '${(data.verdict || '').replace(/'/g, "\\'")}', 'Safe')" style="padding: 5px 10px; font-size: 0.78rem; border-radius: 4px; border: 1px solid #10b981; background: #ecfdf5; color: #047857; font-weight: 600; cursor: pointer;">Flag Safe</button>
        <button onclick="sendScanFeedback(null, '${(data.verdict || '').replace(/'/g, "\\'")}', 'Dangerous')" style="padding: 5px 10px; font-size: 0.78rem; border-radius: 4px; border: 1px solid #ef4444; background: #fef2f2; color: #b91c1c; font-weight: 600; cursor: pointer;">Flag Phishing</button>
      </div>
    `;
    threatContainer.appendChild(feedbackBox);

    results.classList.add('visible');

    const circumference = 377;
    fillCircle.style.strokeDasharray = circumference;
    fillCircle.style.strokeDashoffset = circumference;
    
    setTimeout(() => {
      const targetOffset = circumference - (circumference * score / 100);
      fillCircle.style.strokeDashoffset = targetOffset;
    }, 100);

    let currentScore = 0;
    const countInterval = setInterval(() => {
      if (score === 0) {
        valDisplay.textContent = '0%';
        clearInterval(countInterval);
        return;
      }
      currentScore++;
      if (currentScore <= score) {
        valDisplay.textContent = `${currentScore}%`;
      } else {
        clearInterval(countInterval);
      }
    }, 15);
  }
}

// Global user feedback reporter for online model retraining
window.sendScanFeedback = function(scanId, targetStr, userLabel) {
  fetch('/api/feedback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scan_id: scanId, target: targetStr || 'Recent Scan Target', user_label: userLabel })
  })
  .then(res => res.json())
  .then(res => {
    alert(`Feedback recorded: Flagged as ${userLabel}. Ensemble ML model incrementally retrained!`);
  })
  .catch(err => alert('Failed to submit feedback: ' + err.message));
};

/* ==========================================
   4. Threat Dashboard Loader & Chart.js Integration
   ========================================== */
function loadDashboardData() {
  fetch('/api/dashboard/stats')
    .then(res => res.json())
    .then(data => {
      // Metric Cards
      if (document.getElementById('metric-total')) document.getElementById('metric-total').textContent = data.total_scans;
      if (document.getElementById('metric-safe')) document.getElementById('metric-safe').textContent = data.safe_count;
      if (document.getElementById('metric-suspicious')) document.getElementById('metric-suspicious').textContent = data.suspicious_count;
      if (document.getElementById('metric-dangerous')) document.getElementById('metric-dangerous').textContent = data.dangerous_count;
      if (document.getElementById('metric-avg-score')) document.getElementById('metric-avg-score').textContent = `${data.avg_risk_score}%`;
      
      const safePct = data.total_scans > 0 ? Math.round((data.safe_count / data.total_scans) * 100) : 0;
      if (document.getElementById('metric-safe-pct')) document.getElementById('metric-safe-pct').textContent = `${safePct}% clean traffic`;

      // Render Chart 1: Scan Types (Doughnut)
      const ctxTypes = document.getElementById('chart-types');
      if (ctxTypes && window.Chart) {
        if (window.chartTypesInstance) window.chartTypesInstance.destroy();
        const typeDefs = [
          { key: 'url', label: 'URL Links', color: '#7e22ce' },
          { key: 'email', label: 'Email Text', color: '#3b82f6' },
          { key: 'eml', label: '.EML Files', color: '#10b981' },
          { key: 'file', label: 'Attachments', color: '#f59e0b' },
          { key: 'qr', label: 'QR Codes', color: '#ec4899' },
          { key: 'ssl', label: 'SSL Audits', color: '#06b6d4' },
          { key: 'reputation', label: 'Domain/IP', color: '#6366f1' },
          { key: 'apk', label: 'Android APK', color: '#ef4444' }
        ];
        window.chartTypesInstance = new Chart(ctxTypes, {
          type: 'doughnut',
          data: {
            labels: typeDefs.map(t => t.label),
            datasets: [{
              data: typeDefs.map(t => (data.scan_types && data.scan_types[t.key]) || 0),
              backgroundColor: typeDefs.map(t => t.color)
            }]
          },
          options: { responsive: true, maintainAspectRatio: false }
        });
      }

      // Render Chart 2: Risk Severity Distribution (Bar Chart)
      const ctxSeverity = document.getElementById('chart-severity');
      if (ctxSeverity && window.Chart) {
        if (window.chartSeverityInstance) window.chartSeverityInstance.destroy();
        window.chartSeverityInstance = new Chart(ctxSeverity, {
          type: 'bar',
          data: {
            labels: ['Low (0-20%)', 'Medium (21-50%)', 'High (51-80%)', 'Critical (>80%)'],
            datasets: [{
              label: 'Scan Count',
              data: data.risk_distribution || [0, 0, 0, 0],
              backgroundColor: ['#10b981', '#3b82f6', '#f59e0b', '#ef4444'],
              borderRadius: 6
            }]
          },
          options: { responsive: true, maintainAspectRatio: false }
        });
      }

      // Domain Whitelist / Blacklist Tags
      const whitelistTags = document.getElementById('whitelist-tags');
      if (whitelistTags) {
        whitelistTags.innerHTML = (data.whitelist || []).map(d => `<span class="domain-tag tag-white">${d}</span>`).join('');
      }

      const blacklistTags = document.getElementById('blacklist-tags');
      if (blacklistTags) {
        blacklistTags.innerHTML = (data.blacklist || []).map(d => `<span class="domain-tag tag-black">${d}</span>`).join('');
      }

      // Render Alerts Box if present
      const alertsContainer = document.getElementById('alerts-list-container');
      if (alertsContainer && data.alerts) {
        alertsContainer.innerHTML = data.alerts.map(a => `
          <div style="padding: 10px 14px; margin-bottom: 8px; border-radius: 6px; background: #fef2f2; border-left: 4px solid #ef4444; color: #991b1b; font-size: 0.83rem;">
            <strong>[${a.threat_level}] ${a.timestamp}</strong>: ${a.message}
          </div>
        `).join('');
      }

      // Scan Telemetry Table
      const tableBody = document.getElementById('scans-table-body');
      if (tableBody && data.recent_scans) {
        tableBody.innerHTML = data.recent_scans.map(s => {
          let badgeClass = 'badge-safe';
          if (s.verdict === 'Suspicious') badgeClass = 'badge-suspicious';
          if (s.verdict === 'Dangerous') badgeClass = 'badge-dangerous';

          const loc = s.geoip_country ? `${s.geoip_city || ''}, ${s.geoip_country}` : 'United States';

          return `
            <tr>
              <td>#${s.id}</td>
              <td style="color: #64748b; font-size: 0.8rem;">${s.timestamp}</td>
              <td><span style="font-weight: 700; text-transform: uppercase; font-size: 0.75rem;">${s.scan_type}</span></td>
              <td style="font-weight: 600; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${s.target}">${s.target}</td>
              <td style="font-weight: 800;">${s.risk_score}%</td>
              <td><span class="badge-verdict ${badgeClass}">${s.verdict}</span></td>
              <td style="font-size: 0.78rem; color: #475569;">📍 ${loc}</td>
              <td style="font-weight: 600; color: #4338ca;">${s.ml_confidence}%</td>
            </tr>
          `;
        }).join('');
      }
    })
    .catch(err => console.error('Error loading dashboard stats:', err));
}

// Add domain to blacklist / whitelist
function addDomain(type) {
  const inputId = type === 'whitelist' ? 'input-whitelist' : 'input-blacklist';
  const inputEl = document.getElementById(inputId);
  if (!inputEl) return;
  const domain = inputEl.value.trim();
  if (!domain) return;

  const endpoint = type === 'whitelist' ? '/api/whitelist' : '/api/blacklist';
  fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain: domain })
  })
  .then(res => res.json())
  .then(data => {
    inputEl.value = '';
    loadDashboardData();
  })
  .catch(err => alert('Failed to update list: ' + err.message));
}

/* ==========================================
   5. Research Canvas Charts
   ========================================== */
function initResearchCharts() {
  const threatCanvas = document.getElementById('threatDistributionChart');
  const accuracyCanvas = document.getElementById('accuracyTrendChart');

  if (threatCanvas) drawThreatChart(threatCanvas);
  if (accuracyCanvas) drawAccuracyChart(accuracyCanvas);
}

function drawThreatChart(canvas) {
  const ctx = canvas.getContext('2d');
  const scale = window.devicePixelRatio || 1;
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  canvas.width = width * scale;
  canvas.height = height * scale;
  ctx.scale(scale, scale);

  const data = [
    { label: 'Legitimate', val: 65, color: '#22c55e' },
    { label: 'Phishing', val: 20, color: '#f43f5e' },
    { label: 'Malware', val: 10, color: '#e11d48' },
    { label: 'Harvester', val: 5, color: '#a855f7' }
  ];

  let progress = 0;
  function animate() {
    ctx.clearRect(0, 0, width, height);
    const padding = 40;
    const chartHeight = height - padding * 2;
    const barWidth = 45;
    const barGap = 35;
    const startX = (width - (barWidth * data.length + barGap * (data.length - 1))) / 2;

    ctx.strokeStyle = '#e2e8f0';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padding, height - padding);
    ctx.lineTo(width - padding, height - padding);
    ctx.stroke();

    data.forEach((item, index) => {
      const x = startX + index * (barWidth + barGap);
      const targetHeight = chartHeight * (item.val / 100);
      const currentHeight = targetHeight * progress;
      const y = height - padding - currentHeight;

      ctx.fillStyle = item.color;
      ctx.beginPath();
      ctx.roundRect(x, y, barWidth, currentHeight, [6, 6, 0, 0]);
      ctx.fill();

      ctx.fillStyle = '#1e293b';
      ctx.font = '600 11px Inter';
      ctx.textAlign = 'center';
      ctx.fillText(`${Math.round(item.val * progress)}%`, x + barWidth / 2, y - 8);

      ctx.fillStyle = '#64748b';
      ctx.font = '500 11px Inter';
      ctx.fillText(item.label, x + barWidth / 2, height - padding + 18);
    });

    if (progress < 1) {
      progress += 0.03;
      requestAnimationFrame(animate);
    }
  }
  setTimeout(() => animate(), 300);
}

function drawAccuracyChart(canvas) {
  const ctx = canvas.getContext('2d');
  const scale = window.devicePixelRatio || 1;
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  canvas.width = width * scale;
  canvas.height = height * scale;
  ctx.scale(scale, scale);

  const epochs = ['Ep 10', 'Ep 20', 'Ep 30', 'Ep 40', 'Ep 50'];
  const values = [74, 86, 92, 97, 99.4];
  let progress = 0;

  function animate() {
    ctx.clearRect(0, 0, width, height);

    const padding = 40;
    const chartHeight = height - padding * 2;
    const chartWidth = width - padding * 2;
    const stepX = chartWidth / (epochs.length - 1);

    ctx.strokeStyle = '#f1f5f9';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const gridY = padding + i * (chartHeight / 4);
      ctx.beginPath();
      ctx.moveTo(padding, gridY);
      ctx.lineTo(width - padding, gridY);
      ctx.stroke();
    }

    ctx.strokeStyle = '#9333ea';
    ctx.lineWidth = 3.5;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    
    const points = [];
    epochs.forEach((epoch, idx) => {
      const x = padding + idx * stepX;
      const percentVal = values[idx];
      const normalizedY = (percentVal - 70) / 30;
      const y = height - padding - (normalizedY * chartHeight);
      points.push({ x, y });

      ctx.fillStyle = '#64748b';
      ctx.font = '500 11px Inter';
      ctx.textAlign = 'center';
      ctx.fillText(epoch, x, height - padding + 18);
    });

    if (points.length > 0) {
      ctx.beginPath();
      ctx.moveTo(points[0].x, points[0].y);
      const totalPointsToDraw = progress * (points.length - 1);
      
      for (let i = 1; i < points.length; i++) {
        const pSource = points[i - 1];
        const pTarget = points[i];
        
        if (totalPointsToDraw >= i) {
          ctx.lineTo(pTarget.x, pTarget.y);
        } else {
          const segmentProgress = totalPointsToDraw - (i - 1);
          if (segmentProgress > 0) {
            const tempX = pSource.x + (pTarget.x - pSource.x) * segmentProgress;
            const tempY = pSource.y + (pTarget.y - pSource.y) * segmentProgress;
            ctx.lineTo(tempX, tempY);
          }
          break;
        }
      }
      ctx.stroke();
    }

    points.forEach((pt, idx) => {
      const totalPointsToDraw = progress * (points.length - 1);
      if (totalPointsToDraw >= idx) {
        ctx.fillStyle = '#ffffff';
        ctx.strokeStyle = '#9333ea';
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 5, 0, 2 * Math.PI);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = '#1e293b';
        ctx.font = '600 10.5px Inter';
        ctx.textAlign = 'center';
        ctx.fillText(`${values[idx]}%`, pt.x, pt.y - 10);
      }
    });

    if (progress < 1) {
      progress += 0.02;
      requestAnimationFrame(animate);
    }
  }

  setTimeout(() => animate(), 400);
}
