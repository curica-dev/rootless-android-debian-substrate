(function () {
  'use strict';

  const REPO_SLUG = 'curica-dev/rootless-android-debian-substrate';
  const RELEASES_API_URL = `https://api.github.com/repos/${REPO_SLUG}/releases?per_page=10`;
  const DEFAULT_LAN_URL = 'http://192.168.43.1:8080/mobile-debian.apk';
  const THEME_STORAGE_KEY = 'substrate-portal-theme';

  const DEFAULT_RELEASE = {
    tag: 'v1.0.0-rc1',
    apkUrl: `https://github.com/${REPO_SLUG}/releases/download/v1.0.0-rc1/mobile-debian.apk`,
    apkBytes: 340369083,
    sha256Hex: '780e91983c049e8b635f4eab70e7764834c1f427d8fb07c433d73cea2f70d8dc',
    checksumB64: 'eA6RmDwEnotjX06rcOd2SDTB9CfY-wfEM9c86i9w2Nw',
    qrPngUrl: './substrate-qr.png',
    qrJsonUrl: './substrate-qr.json',
    sha256SumsUrl: './SHA256SUMS',
    qrJsonSha256: 'ea1a8498c6e90fb77e0544fdca2a8b9fe2c9ad003266a9cf63a4349e687a183b',
    qrPngSha256: 'd1b5d661953e123f8a124420adcfe48c582fcf9c23bdfb66a72b173a530f41fd',
    isLocalStaged: true,
  };

  const state = {
    releases: [DEFAULT_RELEASE],
    activeTag: DEFAULT_RELEASE.tag,
    toastTimer: null,
  };

  const dom = {
    themeMeta: document.querySelector('meta[name="theme-color"]'),
    themeToggle: document.getElementById('theme-toggle'),
    themeToggleLabel: document.getElementById('theme-toggle-label'),
    headerDownloadApk: document.getElementById('header-download-apk'),
    releaseSelect: document.getElementById('release-select'),
    qrPassImage: document.getElementById('qr-pass-image'),
    openFullscreenQr: document.getElementById('open-fullscreen-qr'),
    passReleaseTag: document.getElementById('pass-release-tag'),
    passApkBytes: document.getElementById('pass-apk-bytes'),
    passChecksumB64: document.getElementById('pass-checksum-b64'),
    passLinkApk: document.getElementById('pass-link-apk'),
    passLinkQrPng: document.getElementById('pass-link-qr-png'),
    passLinkQrJson: document.getElementById('pass-link-qr-json'),
    passLinkSha256Sums: document.getElementById('pass-link-sha256sums'),
    releaseStatusNote: document.getElementById('release-status-note'),

    verifyTagLabel: document.getElementById('verify-tag-label'),
    verifySha256Hex: document.getElementById('verify-sha256-hex'),
    verifyChecksumB64: document.getElementById('verify-checksum-b64'),
    verifyCliCommand: document.getElementById('verify-cli-command'),
    verifyQrJsonSha256: document.getElementById('verify-qr-json-sha256'),
    verifyQrPngSha256: document.getElementById('verify-qr-png-sha256'),
    qrJsonViewer: document.getElementById('qr-json-viewer'),

    copySha256Hex: document.getElementById('copy-sha256-hex'),
    copyChecksumB64: document.getElementById('copy-checksum-b64'),
    copyVerifyCmd: document.getElementById('copy-verify-cmd'),
    copyQrJson: document.getElementById('copy-qr-json'),
    downloadQrJson: document.getElementById('download-qr-json'),

    lanApkUrl: document.getElementById('lan-apk-url'),
    resetLanUrl: document.getElementById('reset-lan-url'),
    lanUrlHint: document.getElementById('lan-url-hint'),
    lanCommandsPreview: document.getElementById('lan-commands-preview'),
    copyLanCommands: document.getElementById('copy-lan-commands'),
    lanJsonPreview: document.getElementById('lan-json-preview'),
    copyLanJson: document.getElementById('copy-lan-json'),
    downloadLanJson: document.getElementById('download-lan-json'),

    fullscreenModal: document.getElementById('fullscreen-qr-modal'),
    closeFullscreenQr: document.getElementById('close-fullscreen-qr'),
    fullscreenQrImage: document.getElementById('fullscreen-qr-image'),
    modalReleaseTag: document.getElementById('modal-release-tag'),
    modalChecksumB64: document.getElementById('modal-checksum-b64'),

    copyToast: document.getElementById('copy-toast'),
  };

  function getActiveRelease() {
    return state.releases.find((rel) => rel.tag === state.activeTag) || state.releases[0];
  }

  function hexToUrlSafeBase64(hex) {
    const clean = String(hex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) {
      return '';
    }
    let binary = '';
    for (let i = 0; i < clean.length; i += 2) {
      binary += String.fromCharCode(parseInt(clean.slice(i, i + 2), 16));
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function formatDecimalMegabytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) {
      return '';
    }
    return `${(bytes / 1000000).toFixed(1)} MB`;
  }

  function formatIntegerBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) {
      return 'Unknown';
    }
    return `${bytes.toLocaleString('en-US')} bytes`;
  }

  function buildProvisioningJson(downloadUrl, checksumB64) {
    const payload = {
      'android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME': 'dev.substrate.debian/.engine.DpmAdmin',
      'android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION': downloadUrl,
      'android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM': checksumB64,
      'android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED': true,
      'android.app.extra.PROVISIONING_ALLOW_OFFLINE': true,
      'android.app.extra.PROVISIONING_SKIP_ENCRYPTION': false,
    };
    return `${JSON.stringify(payload, null, 2)}\n`;
  }

  function applyTheme(theme) {
    const isLight = theme === 'light';
    if (isLight) {
      document.documentElement.setAttribute('data-theme', 'light');
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
    if (dom.themeMeta) {
      dom.themeMeta.setAttribute('content', isLight ? '#f5f6f8' : '#0e1014');
    }
    if (dom.themeToggle) {
      dom.themeToggle.setAttribute('aria-pressed', String(isLight));
    }
    if (dom.themeToggleLabel) {
      dom.themeToggleLabel.textContent = isLight ? 'Dark' : 'Light';
    }
  }

  function initTheme() {
    let saved = null;
    try {
      saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    } catch (_err) {
      saved = null;
    }
    applyTheme(saved === 'light' ? 'light' : 'dark');

    if (dom.themeToggle) {
      dom.themeToggle.addEventListener('click', () => {
        const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
        applyTheme(next);
        try {
          window.localStorage.setItem(THEME_STORAGE_KEY, next);
        } catch (_err) {
          /* Ignore storage restrictions in private contexts */
        }
      });
    }
  }

  function showToast(message) {
    if (!dom.copyToast) return;
    dom.copyToast.textContent = message;
    dom.copyToast.classList.add('is-visible');
    if (state.toastTimer) {
      window.clearTimeout(state.toastTimer);
    }
    state.toastTimer = window.setTimeout(() => {
      dom.copyToast.classList.remove('is-visible');
      state.toastTimer = null;
    }, 2200);
  }

  async function copyText(text, buttonEl, toastLabel) {
    let ok = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch (_err) {
        ok = false;
      }
    }

    if (!ok) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        ok = document.execCommand('copy');
      } catch (_err) {
        ok = false;
      }
      document.body.removeChild(ta);
    }

    if (ok) {
      if (buttonEl) {
        if (!buttonEl.dataset.originalLabel) {
          buttonEl.dataset.originalLabel = buttonEl.textContent;
        }
        buttonEl.textContent = 'Copied';
        window.setTimeout(() => {
          buttonEl.textContent = buttonEl.dataset.originalLabel;
        }, 1500);
      }
      showToast(toastLabel || 'Copied to clipboard');
    } else {
      showToast('Clipboard access unavailable — select and copy manually');
    }
  }

  function downloadJsonFile(filename, content) {
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function updateLanHelper() {
    const rel = getActiveRelease();
    const rawValue = dom.lanApkUrl ? dom.lanApkUrl.value.trim() : '';
    const effectiveUrl = rawValue || DEFAULT_LAN_URL;

    let port = '8080';
    let filename = 'mobile-debian.apk';
    let hintText = 'Enter the reachable IP and port of the host serving mobile-debian.apk on the same Wi-Fi or hotspot subnet.';
    let hintClass = 'field-hint';

    try {
      const parsed = new URL(effectiveUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        hintText = 'Use an http:// or https:// URL reachable from the Android device over Wi-Fi.';
        hintClass = 'field-hint is-warning';
      } else {
        port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
        const seg = parsed.pathname.split('/').filter(Boolean).pop();
        if (seg) {
          filename = seg;
        }
        if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1') {
          hintText = 'Android Managed Provisioning cannot reach localhost — replace with your host Wi-Fi or hotspot LAN IP.';
          hintClass = 'field-hint is-warning';
        } else {
          hintText = `LAN payload ready (${rel.tag} checksum preserved).`;
          hintClass = 'field-hint is-ok';
        }
      }
    } catch (_err) {
      hintText = 'Enter a full URL such as http://192.168.43.1:8080/mobile-debian.apk.';
      hintClass = 'field-hint is-warning';
    }

    if (dom.lanUrlHint) {
      dom.lanUrlHint.textContent = hintText;
      dom.lanUrlHint.className = hintClass;
    }

    const safeShellUrl = effectiveUrl.replace(/"/g, '\\"');
    const safeFile = filename.replace(/[^A-Za-z0-9._-]/g, '') || 'mobile-debian.apk';

    if (dom.lanCommandsPreview) {
      dom.lanCommandsPreview.textContent =
        `python3 -m http.server ${port} --bind 0.0.0.0\n` +
        `./tools/gen_qr.sh --apk ${safeFile} --url "${safeShellUrl}"`;
    }

    if (dom.lanJsonPreview) {
      dom.lanJsonPreview.textContent = buildProvisioningJson(effectiveUrl, rel.checksumB64);
    }
  }

  function renderRelease(rel) {
    state.activeTag = rel.tag;

    const mbLabel = formatDecimalMegabytes(rel.apkBytes);
    if (dom.headerDownloadApk) {
      dom.headerDownloadApk.href = rel.apkUrl;
      dom.headerDownloadApk.textContent = mbLabel ? `Download APK (${mbLabel})` : 'Download APK';
    }

    if (dom.qrPassImage) {
      dom.qrPassImage.src = rel.qrPngUrl;
      dom.qrPassImage.alt = `Android 6-tap Managed Provisioning QR code for SUBSTRATE-MD-1.0 ${rel.tag}`;
    }

    if (dom.fullscreenQrImage) {
      dom.fullscreenQrImage.src = rel.qrPngUrl;
    }

    if (dom.passReleaseTag) dom.passReleaseTag.textContent = rel.tag;
    if (dom.modalReleaseTag) dom.modalReleaseTag.textContent = rel.tag;
    if (dom.passApkBytes) dom.passApkBytes.textContent = formatIntegerBytes(rel.apkBytes);
    if (dom.passChecksumB64) dom.passChecksumB64.textContent = rel.checksumB64;
    if (dom.modalChecksumB64) {
      dom.modalChecksumB64.textContent = `SHA-256 (URL-Safe Base64): ${rel.checksumB64}`;
    }

    if (dom.passLinkApk) dom.passLinkApk.href = rel.apkUrl;
    if (dom.passLinkQrPng) {
      dom.passLinkQrPng.href = rel.qrPngUrl;
      if (rel.isLocalStaged) {
        dom.passLinkQrPng.setAttribute('download', 'substrate-qr.png');
      } else {
        dom.passLinkQrPng.removeAttribute('download');
      }
    }
    if (dom.passLinkQrJson) {
      dom.passLinkQrJson.href = rel.qrJsonUrl || '#verify';
      if (rel.isLocalStaged) {
        dom.passLinkQrJson.setAttribute('download', 'substrate-qr.json');
      } else {
        dom.passLinkQrJson.removeAttribute('download');
      }
    }
    if (dom.passLinkSha256Sums) {
      if (rel.sha256SumsUrl) {
        dom.passLinkSha256Sums.href = rel.sha256SumsUrl;
        dom.passLinkSha256Sums.hidden = false;
      } else {
        dom.passLinkSha256Sums.hidden = true;
      }
    }

    if (dom.verifyTagLabel) dom.verifyTagLabel.textContent = rel.tag;
    if (dom.verifySha256Hex) dom.verifySha256Hex.textContent = rel.sha256Hex || 'See SHA256SUMS';
    if (dom.verifyChecksumB64) dom.verifyChecksumB64.textContent = rel.checksumB64;
    if (dom.verifyQrJsonSha256) {
      dom.verifyQrJsonSha256.textContent = rel.qrJsonSha256 || 'See release SHA256SUMS';
    }
    if (dom.verifyQrPngSha256) {
      dom.verifyQrPngSha256.textContent = rel.qrPngSha256 || 'See release SHA256SUMS';
    }

    if (dom.qrJsonViewer) {
      dom.qrJsonViewer.textContent = buildProvisioningJson(rel.apkUrl, rel.checksumB64);
    }

    if (dom.releaseSelect && dom.releaseSelect.value !== rel.tag) {
      dom.releaseSelect.value = rel.tag;
    }

    updateLanHelper();
  }

  function populateReleaseSelect() {
    if (!dom.releaseSelect) return;
    dom.releaseSelect.innerHTML = '';
    state.releases.forEach((rel, index) => {
      const opt = document.createElement('option');
      opt.value = rel.tag;
      opt.textContent = index === 0 && state.releases.length > 1 ? `${rel.tag} (latest)` : rel.tag;
      dom.releaseSelect.appendChild(opt);
    });
    dom.releaseSelect.value = state.activeTag;
  }

  function parseGitHubRelease(rawRelease) {
    if (!rawRelease || rawRelease.draft || !Array.isArray(rawRelease.assets)) {
      return null;
    }
    const assets = rawRelease.assets;
    const apkAsset = assets.find((a) => a.name === 'mobile-debian.apk');
    const qrPngAsset = assets.find((a) => a.name === 'substrate-qr.png');
    if (!apkAsset || !qrPngAsset) {
      return null;
    }

    const tag = rawRelease.tag_name;
    if (tag === DEFAULT_RELEASE.tag) {
      return { ...DEFAULT_RELEASE };
    }

    const digestRaw = typeof apkAsset.digest === 'string' ? apkAsset.digest : '';
    const sha256Hex = digestRaw.startsWith('sha256:') ? digestRaw.slice(7).trim() : '';
    const checksumB64 = hexToUrlSafeBase64(sha256Hex);
    if (!checksumB64) {
      return null;
    }

    const qrJsonAsset = assets.find((a) => a.name === 'substrate-qr.json');
    const sumsAsset = assets.find((a) => a.name === 'SHA256SUMS');
    const jsonDigest = qrJsonAsset && typeof qrJsonAsset.digest === 'string' && qrJsonAsset.digest.startsWith('sha256:')
      ? qrJsonAsset.digest.slice(7).trim()
      : '';
    const pngDigest = typeof qrPngAsset.digest === 'string' && qrPngAsset.digest.startsWith('sha256:')
      ? qrPngAsset.digest.slice(7).trim()
      : '';

    return {
      tag,
      apkUrl: apkAsset.browser_download_url,
      apkBytes: Number(apkAsset.size) || 0,
      sha256Hex,
      checksumB64,
      qrPngUrl: qrPngAsset.browser_download_url,
      qrJsonUrl: qrJsonAsset ? qrJsonAsset.browser_download_url : '',
      sha256SumsUrl: sumsAsset ? sumsAsset.browser_download_url : '',
      qrJsonSha256: jsonDigest,
      qrPngSha256: pngDigest,
      isLocalStaged: false,
    };
  }

  async function refreshReleasesFromGitHub() {
    if (typeof window.fetch !== 'function' || typeof window.AbortController !== 'function') {
      return;
    }
    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), 4500);

    try {
      const response = await window.fetch(RELEASES_API_URL, {
        headers: { Accept: 'application/vnd.github+json' },
        signal: controller.signal,
      });
      if (!response.ok) {
        return;
      }
      const list = await response.json();
      if (!Array.isArray(list)) {
        return;
      }

      const parsed = list.map(parseGitHubRelease).filter(Boolean);
      if (parsed.length === 0) {
        return;
      }

      if (!parsed.some((rel) => rel.tag === DEFAULT_RELEASE.tag)) {
        parsed.push(DEFAULT_RELEASE);
      }

      state.releases = parsed;
      const latest = parsed[0];
      populateReleaseSelect();

      if (latest.tag !== DEFAULT_RELEASE.tag) {
        renderRelease(latest);
        if (dom.releaseStatusNote) {
          dom.releaseStatusNote.textContent = `Auto-selected latest GitHub Release (${latest.tag}). Switch tags above anytime.`;
        }
      } else if (dom.releaseStatusNote) {
        dom.releaseStatusNote.textContent = `Verified latest release on GitHub (${latest.tag}).`;
      }
    } catch (_err) {
      /* Offline or API rate-limited: stay gracefully on baked-in v1.0.0-rc1 assets */
    } finally {
      window.clearTimeout(timeoutId);
    }
  }

  function openFullscreenModal() {
    if (!dom.fullscreenModal) return;
    dom.fullscreenModal.hidden = false;
    document.body.classList.add('modal-open');
    if (dom.closeFullscreenQr) {
      dom.closeFullscreenQr.focus();
    }
  }

  function closeFullscreenModal() {
    if (!dom.fullscreenModal || dom.fullscreenModal.hidden) return;
    dom.fullscreenModal.hidden = true;
    document.body.classList.remove('modal-open');
    if (dom.openFullscreenQr) {
      dom.openFullscreenQr.focus();
    }
  }

  function bindEvents() {
    if (dom.releaseSelect) {
      dom.releaseSelect.addEventListener('change', () => {
        const selected = state.releases.find((rel) => rel.tag === dom.releaseSelect.value);
        if (selected) {
          renderRelease(selected);
          if (dom.releaseStatusNote) {
            dom.releaseStatusNote.textContent = selected.isLocalStaged
              ? `Using offline-staged assets for ${selected.tag}.`
              : `Using GitHub Release assets for ${selected.tag}.`;
          }
        }
      });
    }

    if (dom.openFullscreenQr) {
      dom.openFullscreenQr.addEventListener('click', openFullscreenModal);
    }
    if (dom.closeFullscreenQr) {
      dom.closeFullscreenQr.addEventListener('click', closeFullscreenModal);
    }
    if (dom.fullscreenModal) {
      dom.fullscreenModal.addEventListener('click', (event) => {
        if (event.target === dom.fullscreenModal) {
          closeFullscreenModal();
        }
      });
    }

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        closeFullscreenModal();
      }
    });

    if (dom.copySha256Hex) {
      dom.copySha256Hex.addEventListener('click', () => {
        copyText(getActiveRelease().sha256Hex, dom.copySha256Hex, 'Copied APK SHA-256 hex');
      });
    }

    if (dom.copyChecksumB64) {
      dom.copyChecksumB64.addEventListener('click', () => {
        copyText(getActiveRelease().checksumB64, dom.copyChecksumB64, 'Copied Base64 provisioning checksum');
      });
    }

    if (dom.copyVerifyCmd && dom.verifyCliCommand) {
      dom.copyVerifyCmd.addEventListener('click', () => {
        copyText(dom.verifyCliCommand.textContent, dom.copyVerifyCmd, 'Copied verification command');
      });
    }

    if (dom.copyQrJson && dom.qrJsonViewer) {
      dom.copyQrJson.addEventListener('click', () => {
        copyText(dom.qrJsonViewer.textContent, dom.copyQrJson, 'Copied substrate-qr.json');
      });
    }

    if (dom.downloadQrJson && dom.qrJsonViewer) {
      dom.downloadQrJson.addEventListener('click', () => {
        downloadJsonFile('substrate-qr.json', dom.qrJsonViewer.textContent);
        showToast('Downloaded substrate-qr.json');
      });
    }

    if (dom.lanApkUrl) {
      dom.lanApkUrl.addEventListener('input', updateLanHelper);
    }

    if (dom.resetLanUrl && dom.lanApkUrl) {
      dom.resetLanUrl.addEventListener('click', () => {
        dom.lanApkUrl.value = DEFAULT_LAN_URL;
        updateLanHelper();
        showToast('Reset LAN URL to default');
      });
    }

    if (dom.copyLanCommands && dom.lanCommandsPreview) {
      dom.copyLanCommands.addEventListener('click', () => {
        copyText(dom.lanCommandsPreview.textContent, dom.copyLanCommands, 'Copied LAN serve & QR commands');
      });
    }

    if (dom.copyLanJson && dom.lanJsonPreview) {
      dom.copyLanJson.addEventListener('click', () => {
        copyText(dom.lanJsonPreview.textContent, dom.copyLanJson, 'Copied LAN provisioning JSON');
      });
    }

    if (dom.downloadLanJson && dom.lanJsonPreview) {
      dom.downloadLanJson.addEventListener('click', () => {
        downloadJsonFile('substrate-qr-lan.json', dom.lanJsonPreview.textContent);
        showToast('Downloaded substrate-qr-lan.json');
      });
    }
  }

  initTheme();
  populateReleaseSelect();
  renderRelease(DEFAULT_RELEASE);
  bindEvents();
  refreshReleasesFromGitHub();
})();
