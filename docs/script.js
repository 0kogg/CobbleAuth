(function () {
  "use strict";

  const REPO = "0kogg/CobbleAuth";
  const DEFAULT_MC_VERSIONS = ["26.3", "26.2", "26.1.2"];
  const RELEASES_URL = "https://github.com/" + REPO + "/releases";
  const MODRINTH_URL = "https://modrinth.com/mod/";
  const LEGACY_RELEASE_CACHE_KEY = "cobbleauth-releases-v1";
  const RELEASE_CACHE_KEY = "cobbleauth-releases-v2";
  const PREFS_KEY = "cobbleauth-prefs-v1";
  const THEME_KEY = "cobbleauth-theme";
  const CACHE_TTL_MS = 10 * 60 * 1000;
  const THEME_MODES = ["auto", "light", "dark"];
  const FALLBACK = [
    {
      tag_name: "v1.0.0",
      prerelease: false,
      html_url: RELEASES_URL + "/tag/v1.0.0",
      assets: [
        "cobbleauth-fabric-1.0.0+26.3.jar",
        "cobbleauth-fabric-1.0.0+26.2.jar",
        "cobbleauth-fabric-1.0.0+26.1.2.jar",
        "cobbleauth-neoforge-1.0.0+26.3.jar",
        "cobbleauth-neoforge-1.0.0+26.2.jar",
        "cobbleauth-neoforge-1.0.0+26.1.2.jar",
        "SHA256SUMS.txt"
      ].map(function (name) {
        return {
          name: name,
          browser_download_url: RELEASES_URL + "/download/v1.0.0/" + name
        };
      })
    }
  ];

  const releaseSelect = document.getElementById("release-select");
  const loaderInputs = Array.from(document.querySelectorAll('#loader-group input[name="loader"]'));
  const mcSelect = document.getElementById("mc-select");
  const downloadBtn = document.getElementById("download-btn");
  const downloadBtnText = document.getElementById("download-btn-text");
  const depLine = document.getElementById("dep-line");
  const recommendedLine = document.getElementById("recommended-line");
  const assetMeta = document.getElementById("asset-meta");
  const checksumsLink = document.getElementById("checksums-link");
  const releaseLink = document.getElementById("release-link");
  const tableVersion = document.getElementById("table-version");
  const matrixBody = document.getElementById("matrix-body");
  const themeToggle = document.getElementById("theme-toggle");
  const copyButtons = Array.from(document.querySelectorAll(".copy-btn[data-copy-target]"));
  const navAnchors = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));

  function readStorage(storage, key) {
    try {
      return storage ? storage.getItem(key) : null;
    } catch (_err) {
      return null;
    }
  }

  function writeStorage(storage, key, value) {
    try {
      if (storage) storage.setItem(key, value);
    } catch (_err) {
      // Ignore storage quota / privacy mode restrictions.
    }
  }

  function removeStorage(storage, key) {
    try {
      if (storage) storage.removeItem(key);
    } catch (_err) {
      // Ignore privacy mode restrictions.
    }
  }

  function safeUrl(rawUrl, fallbackUrl) {
    try {
      const parsed = new URL(rawUrl, RELEASES_URL);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.href;
      }
    } catch (_err) {
      // Ignore malformed URLs and fall back below.
    }
    return fallbackUrl;
  }

  function compareVersions(a, b) {
    const pa = String(a).split(".").map(function (n) {
      return parseInt(n, 10) || 0;
    });
    const pb = String(b).split(".").map(function (n) {
      return parseInt(n, 10) || 0;
    });
    const len = Math.max(pa.length, pb.length);
    for (let i = 0; i < len; i++) {
      const da = pa[i] || 0;
      const db = pb[i] || 0;
      if (da !== db) return db - da;
    }
    return String(b).localeCompare(String(a));
  }

  function extractMcVersions(rel) {
    const found = new Set();
    (rel.assets || []).forEach(function (a) {
      if (!a || typeof a.name !== "string") return;
      if (!a.name.endsWith(".jar") || a.name.endsWith("-sources.jar")) return;
      const match = a.name.match(/\+([0-9]+(?:\.[0-9]+)*)\.jar$/);
      if (match) {
        found.add(match[1]);
      }
    });
    if (found.size === 0) return DEFAULT_MC_VERSIONS.slice();
    return Array.from(found).sort(compareVersions);
  }

  function formatBytes(bytes) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) return "";
    if (bytes >= 1024 * 1024) {
      return (bytes / (1024 * 1024)).toFixed(1) + " MB";
    }
    return Math.max(1, Math.round(bytes / 1024)) + " KB";
  }

  function formatDate(iso) {
    if (typeof iso !== "string" || !iso) return "";
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) return "";
    try {
      return parsed.toLocaleDateString("en-US", {
        year: "numeric",
        month: "short",
        day: "numeric"
      });
    } catch (_err) {
      return iso.slice(0, 10);
    }
  }

  function filterValidReleases(data) {
    if (!Array.isArray(data)) return [];
    return data.filter(function (r) {
      return (
        r &&
        typeof r.tag_name === "string" &&
        Array.isArray(r.assets) &&
        r.assets.some(function (a) {
          return typeof a.name === "string" && a.name.endsWith(".jar");
        })
      );
    });
  }

  function loadCachedReleases() {
    removeStorage(window.sessionStorage, LEGACY_RELEASE_CACHE_KEY);
    const raw = readStorage(window.sessionStorage, RELEASE_CACHE_KEY);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed.ts !== "number") return null;
      if (Date.now() - parsed.ts >= CACHE_TTL_MS) {
        removeStorage(window.sessionStorage, RELEASE_CACHE_KEY);
        return null;
      }
      const valid = filterValidReleases(parsed.data);
      if (valid.length === 0) return null;
      return {
        releases: valid,
        fresh: Date.now() - parsed.ts < CACHE_TTL_MS
      };
    } catch (_err) {
      return null;
    }
  }

  function saveCachedReleases(valid) {
    writeStorage(
      window.sessionStorage,
      RELEASE_CACHE_KEY,
      JSON.stringify({ ts: Date.now(), data: valid })
    );
  }

  function loadPrefs() {
    const raw = readStorage(window.localStorage, PREFS_KEY);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch (_err) {
      return null;
    }
  }

  function getSelectedLoader() {
    const checked = loaderInputs.find(function (input) {
      return input.checked;
    });
    return checked ? checked.value : "fabric";
  }

  function setSelectedLoader(value) {
    loaderInputs.forEach(function (input) {
      input.checked = input.value === value;
    });
  }

  function savePrefs() {
    writeStorage(
      window.localStorage,
      PREFS_KEY,
      JSON.stringify({
        release: releaseSelect.value,
        loader: getSelectedLoader(),
        mc: mcSelect.value
      })
    );
  }

  function findAsset(rel, loader, mc) {
    const assets = rel.assets || [];
    const ver = String(rel.tag_name || "").replace(/^v/, "");
    const exact = "cobbleauth-" + loader + "-" + ver + "+" + mc + ".jar";
    return (
      assets.find(function (a) {
        return a && a.name === exact;
      }) ||
      assets.find(function (a) {
        return (
          a &&
          typeof a.name === "string" &&
          a.name.endsWith(".jar") &&
          !a.name.endsWith("-sources.jar") &&
          a.name.indexOf("-" + loader + "-") !== -1 &&
          a.name.indexOf("+" + mc + ".jar") !== -1
        );
      })
    );
  }

  function buildExternalLink(slug, label) {
    const link = document.createElement("a");
    link.href = safeUrl(MODRINTH_URL + slug, MODRINTH_URL);
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = label;
    return link;
  }

  function renderRecommendedMods(loader) {
    if (!recommendedLine) return;
    const fragment = document.createDocumentFragment();
    if (loader === "fabric") {
      fragment.appendChild(buildExternalLink("cloth-config", "Cloth Config"));
      fragment.appendChild(document.createTextNode(" & "));
      fragment.appendChild(buildExternalLink("modmenu", "Mod Menu"));
      fragment.appendChild(document.createTextNode(" (client mods)."));
    } else {
      fragment.appendChild(buildExternalLink("cloth-config", "Cloth Config"));
      fragment.appendChild(document.createTextNode(" (client mod; uses Mods > Config in-game)."));
    }
    recommendedLine.replaceChildren(fragment);
  }

  function buildAssetCell(asset, releaseUrl, isSelected) {
    const cell = document.createElement("td");
    if (asset && typeof asset.name === "string") {
      if (isSelected) {
        cell.classList.add("selected-build");
      }
      const link = document.createElement("a");
      link.href = safeUrl(asset.browser_download_url, releaseUrl);
      link.textContent = "Download .jar";
      link.title = asset.name;
      link.setAttribute("aria-label", "Download " + asset.name);
      if (isSelected) {
        link.setAttribute("aria-current", "true");
      }
      cell.appendChild(link);

      const sizeText = formatBytes(asset.size);
      if (sizeText) {
        const sizeEl = document.createElement("span");
        sizeEl.className = "asset-size";
        sizeEl.textContent = sizeText;
        cell.appendChild(sizeEl);
      }
    } else {
      cell.textContent = "-";
    }
    return cell;
  }

  function renderMatrix(rel, mcVersions, releaseUrl, loader, mc) {
    const fragment = document.createDocumentFragment();
    mcVersions.forEach(function (version) {
      const row = document.createElement("tr");

      const versionCell = document.createElement("td");
      versionCell.textContent = version;
      row.appendChild(versionCell);

      row.appendChild(
        buildAssetCell(findAsset(rel, "fabric", version), releaseUrl, loader === "fabric" && version === mc)
      );
      row.appendChild(
        buildAssetCell(findAsset(rel, "neoforge", version), releaseUrl, loader === "neoforge" && version === mc)
      );

      fragment.appendChild(row);
    });
    matrixBody.replaceChildren(fragment);
  }

  function populateMcVersions(versions, preferredMc) {
    const current = preferredMc || mcSelect.value;
    const fragment = document.createDocumentFragment();
    versions.forEach(function (version) {
      const option = document.createElement("option");
      option.value = version;
      option.textContent = version;
      fragment.appendChild(option);
    });
    mcSelect.replaceChildren(fragment);
    if (current && versions.indexOf(current) !== -1) {
      mcSelect.value = current;
    } else if (versions.length > 0) {
      mcSelect.value = versions[0];
    }
  }

  function getLatestRelease() {
    return (
      releases.find(function (r) {
        return !r.prerelease;
      }) || releases[0]
    );
  }

  function populateReleases(preferredRelease) {
    const previousSelection = preferredRelease || releaseSelect.value;
    const fragment = document.createDocumentFragment();
    const latestRel = getLatestRelease();
    if (latestRel && typeof latestRel.tag_name === "string") {
      const latestOpt = document.createElement("option");
      latestOpt.value = "latest";
      latestOpt.textContent = "Latest (" + latestRel.tag_name + ")";
      fragment.appendChild(latestOpt);
    }
    releases.forEach(function (rel) {
      const option = document.createElement("option");
      const tag = String(rel.tag_name || "");
      option.value = tag;
      option.textContent = tag + (rel.prerelease ? " (Beta)" : "");
      fragment.appendChild(option);
    });
    releaseSelect.replaceChildren(fragment);
    if (
      previousSelection === "latest" ||
      (userSelectedRelease &&
        previousSelection &&
        releases.some(function (rel) {
          return rel.tag_name === previousSelection;
        }))
    ) {
      releaseSelect.value = previousSelection;
    } else if (latestRel) {
      releaseSelect.value = "latest";
    }
  }

  function render(preferredMc) {
    const latestRel = getLatestRelease();
    const rel =
      releaseSelect.value === "latest"
        ? latestRel
        : releases.find(function (r) {
            return r.tag_name === releaseSelect.value;
          }) || latestRel;
    const releaseUrl = safeUrl(rel.html_url, RELEASES_URL);
    const mcVersions = extractMcVersions(rel);
    populateMcVersions(mcVersions, preferredMc);

    const loader = getSelectedLoader();
    const mc = mcSelect.value;
    const match = findAsset(rel, loader, mc);
    const loaderName = loader === "fabric" ? "Fabric" : "NeoForge";

    const btnLabel = match
      ? "Download for " + loaderName + " " + mc
      : "View " + rel.tag_name + " on GitHub";
    downloadBtn.href = match
      ? safeUrl(match.browser_download_url, releaseUrl)
      : releaseUrl;
    if (match && typeof match.name === "string") {
      downloadBtn.setAttribute("title", match.name);
    } else {
      downloadBtn.removeAttribute("title");
    }
    if (downloadBtnText) {
      downloadBtnText.textContent = btnLabel;
    } else {
      downloadBtn.textContent = btnLabel;
    }

    depLine.textContent =
      loader === "fabric"
        ? "Java 25+, Fabric Loader \u22650.18.4, and Fabric API."
        : "Java 25+ and NeoForge " + mc + ".x.";
    renderRecommendedMods(loader);

    if (assetMeta) {
      const fragment = document.createDocumentFragment();
      if (match && typeof match.name === "string") {
        const filenameEl = document.createElement("code");
        filenameEl.className = "asset-filename";
        filenameEl.textContent = match.name;
        fragment.appendChild(filenameEl);
      }
      const details = [
        match ? formatBytes(match.size) : "",
        formatDate(rel.published_at)
      ].filter(Boolean);
      if (details.length > 0) {
        const detailsEl = document.createElement("span");
        detailsEl.className = "asset-details";
        detailsEl.textContent = details.join(" \u00b7 ");
        fragment.appendChild(detailsEl);
      }
      assetMeta.replaceChildren(fragment);
    }

    const sums = (rel.assets || []).find(function (a) {
      return a && a.name === "SHA256SUMS.txt";
    });
    checksumsLink.href = sums ? safeUrl(sums.browser_download_url, releaseUrl) : releaseUrl;
    releaseLink.href = releaseUrl;
    tableVersion.textContent = rel.tag_name;

    renderMatrix(rel, mcVersions, releaseUrl, loader, mc);
  }

  function setNavCurrent(activeHash) {
    navAnchors.forEach(function (link) {
      if (activeHash && link.getAttribute("href") === activeHash) {
        link.setAttribute("aria-current", "location");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  function initActiveNav() {
    const brandLink = document.querySelector('.brand[href="#top"]');

    function syncFromHash() {
      const hash = window.location.hash;
      if (hash === "#top") {
        setNavCurrent("");
      } else if (hash === "#client-setup" || hash === "#server-setup") {
        setNavCurrent("#setup");
      } else {
        setNavCurrent(hash);
      }
    }

    if (brandLink) {
      brandLink.addEventListener("click", function () {
        if (window.location.hash === "#top") {
          window.scrollTo({ top: 0 });
        }
        setNavCurrent("");
      });
    }

    window.addEventListener("hashchange", syncFromHash);
    syncFromHash();

    if (typeof window.IntersectionObserver !== "function") return;
    const sections = navAnchors
      .map(function (link) {
        const href = link.getAttribute("href");
        return href ? document.getElementById(href.slice(1)) : null;
      })
      .filter(Boolean);

    if (sections.length === 0) return;

    const visible = new Set();

    function updateActiveFromScroll() {
      if (window.scrollY < 80) {
        setNavCurrent("");
        return;
      }
      const firstVisible = sections.find(function (sec) {
        return visible.has(sec.id);
      });
      if (firstVisible) {
        setNavCurrent("#" + firstVisible.id);
      }
    }

    const observer = new window.IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            visible.add(entry.target.id);
          } else {
            visible.delete(entry.target.id);
          }
        });
        updateActiveFromScroll();
      },
      { rootMargin: "-20% 0px -60% 0px" }
    );

    sections.forEach(function (sec) {
      observer.observe(sec);
    });
    window.addEventListener("scroll", updateActiveFromScroll, { passive: true });
  }

  function initThemeToggle() {
    if (!themeToggle) return;
    const lightMeta = document.querySelector('meta[name="theme-color"][media*="light"]');
    const darkMeta = document.querySelector('meta[name="theme-color"][media*="dark"]');

    function applyMode(mode) {
      const normalized = THEME_MODES.indexOf(mode) !== -1 ? mode : "auto";
      if (normalized === "auto") {
        delete document.documentElement.dataset.theme;
        removeStorage(window.localStorage, THEME_KEY);
        if (lightMeta) lightMeta.content = "#f5f6f8";
        if (darkMeta) darkMeta.content = "#161b22";
      } else {
        document.documentElement.dataset.theme = normalized;
        writeStorage(window.localStorage, THEME_KEY, normalized);
        const color = normalized === "dark" ? "#161b22" : "#f5f6f8";
        if (lightMeta) lightMeta.content = color;
        if (darkMeta) darkMeta.content = color;
      }

      const display = normalized.charAt(0).toUpperCase() + normalized.slice(1);
      themeToggle.dataset.themeMode = normalized;
      themeToggle.setAttribute("aria-label", "Theme: " + display);
      themeToggle.setAttribute("title", "Theme: " + display + " (click to switch)");
    }

    const stored = readStorage(window.localStorage, THEME_KEY);
    const initial =
      stored === "light" || stored === "dark"
        ? stored
        : document.documentElement.dataset.theme || "auto";
    applyMode(initial);

    themeToggle.addEventListener("click", function () {
      const current = themeToggle.dataset.themeMode || "auto";
      const next = THEME_MODES[(THEME_MODES.indexOf(current) + 1) % THEME_MODES.length];
      applyMode(next);
    });
  }

  function initCopyButtons() {
    copyButtons.forEach(function (btn) {
      const targetId = btn.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;

      let resetTimer = 0;
      btn.addEventListener("click", async function () {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          return;
        }
        try {
          await navigator.clipboard.writeText(target.textContent || "");
          btn.textContent = "Copied!";
          btn.dataset.copied = "true";
          window.clearTimeout(resetTimer);
          resetTimer = window.setTimeout(function () {
            btn.textContent = "Copy";
            delete btn.dataset.copied;
          }, 1600);
        } catch (_err) {
          // Ignore clipboard permission errors silently.
        }
      });
    });
  }

  function releasesSignature(list) {
    return (list || [])
      .map(function (r) {
        const names = (r.assets || [])
          .map(function (a) {
            return a && a.name ? a.name : "";
          })
          .join(",");
        return String(r.tag_name || "") + ":" + names;
      })
      .join("|");
  }

  async function refreshReleases() {
    try {
      const res = await fetch(
        "https://api.github.com/repos/" + REPO + "/releases?per_page=10",
        { cache: "no-store" }
      );
      if (!res.ok) return;
      const data = await res.json();
      const valid = filterValidReleases(data);
      if (valid.length === 0) return;
      const changed = releasesSignature(valid) !== releasesSignature(releases);
      releases = valid;
      saveCachedReleases(valid);
      if (changed) {
        populateReleases();
        render();
      }
    } catch (_err) {
      // Keep fallback or cached release metadata if offline or rate-limited.
    }
  }

  const cached = loadCachedReleases();
  let releases = cached ? cached.releases : FALLBACK;
  const prefs = loadPrefs();
  let userSelectedRelease =
    Boolean(prefs && typeof prefs.release === "string" && prefs.release !== "latest");

  if (prefs && (prefs.loader === "fabric" || prefs.loader === "neoforge")) {
    setSelectedLoader(prefs.loader);
  }

  releaseSelect.addEventListener("change", function () {
    userSelectedRelease = releaseSelect.value !== "latest";
    savePrefs();
    render();
  });
  loaderInputs.forEach(function (input) {
    input.addEventListener("change", function () {
      savePrefs();
      render();
    });
  });
  mcSelect.addEventListener("change", function () {
    savePrefs();
    render();
  });

  initThemeToggle();
  initCopyButtons();
  initActiveNav();
  populateReleases(prefs && typeof prefs.release === "string" ? prefs.release : "latest");
  render(prefs && typeof prefs.mc === "string" ? prefs.mc : null);

  refreshReleases();
})();
