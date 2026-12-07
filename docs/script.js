(function () {
  "use strict";

  const REPO = "0kogg/CobbleAuth";
  const MC_VERSIONS = ["26.3", "26.2", "26.1.2"];
  const RELEASES_URL = "https://github.com/" + REPO + "/releases";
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

  let releases = FALLBACK;
  const releaseSelect = document.getElementById("release-select");
  const loaderSelect = document.getElementById("loader-select");
  const mcSelect = document.getElementById("mc-select");
  const downloadBtn = document.getElementById("download-btn");
  const depLine = document.getElementById("dep-line");
  const checksumsLink = document.getElementById("checksums-link");
  const releaseLink = document.getElementById("release-link");
  const tableVersion = document.getElementById("table-version");
  const matrixBody = document.getElementById("matrix-body");
  const navAnchors = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));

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

  function findAsset(rel, loader, mc) {
    const assets = rel.assets || [];
    const ver = String(rel.tag_name || "").replace(/^v/, "");
    const exact = "cobbleauth-" + loader + "-" + ver + "+" + mc + ".jar";
    return (
      assets.find(function (a) {
        return a.name === exact;
      }) ||
      assets.find(function (a) {
        return (
          typeof a.name === "string" &&
          a.name.endsWith(".jar") &&
          !a.name.endsWith("-sources.jar") &&
          a.name.indexOf("-" + loader + "-") !== -1 &&
          a.name.indexOf("+" + mc + ".jar") !== -1
        );
      })
    );
  }

  function buildAssetCell(asset, releaseUrl) {
    const cell = document.createElement("td");
    if (asset && typeof asset.name === "string") {
      const link = document.createElement("a");
      link.href = safeUrl(asset.browser_download_url, releaseUrl);
      link.textContent = asset.name;
      cell.appendChild(link);
    } else {
      cell.textContent = "-";
    }
    return cell;
  }

  function renderMatrix(rel, releaseUrl) {
    const fragment = document.createDocumentFragment();
    MC_VERSIONS.forEach(function (version) {
      const row = document.createElement("tr");

      const versionCell = document.createElement("td");
      versionCell.textContent = version;
      row.appendChild(versionCell);

      row.appendChild(buildAssetCell(findAsset(rel, "fabric", version), releaseUrl));
      row.appendChild(buildAssetCell(findAsset(rel, "neoforge", version), releaseUrl));

      fragment.appendChild(row);
    });
    matrixBody.replaceChildren(fragment);
  }

  function populateReleases() {
    const previousSelection = releaseSelect.value;
    const fragment = document.createDocumentFragment();
    releases.forEach(function (rel) {
      const option = document.createElement("option");
      const tag = String(rel.tag_name || "");
      option.value = tag;
      option.textContent = tag + (rel.prerelease ? " (Beta)" : "");
      fragment.appendChild(option);
    });
    releaseSelect.replaceChildren(fragment);
    if (
      previousSelection &&
      releases.some(function (rel) {
        return rel.tag_name === previousSelection;
      })
    ) {
      releaseSelect.value = previousSelection;
    }
  }

  function render() {
    const rel =
      releases.find(function (r) {
        return r.tag_name === releaseSelect.value;
      }) || releases[0];
    const releaseUrl = safeUrl(rel.html_url, RELEASES_URL);
    const loader = loaderSelect.value;
    const mc = mcSelect.value;
    const match = findAsset(rel, loader, mc);

    if (match) {
      downloadBtn.href = safeUrl(match.browser_download_url, releaseUrl);
      downloadBtn.textContent = "Download " + match.name;
    } else {
      downloadBtn.href = releaseUrl;
      downloadBtn.textContent = "View " + rel.tag_name + " on GitHub";
    }

    depLine.textContent =
      loader === "fabric"
        ? "Requires Java 25+, Fabric Loader \u22650.18.4, and Fabric API."
        : "Requires Java 25+ and NeoForge " + mc + ".x.";

    const sums = (rel.assets || []).find(function (a) {
      return a.name === "SHA256SUMS.txt";
    });
    checksumsLink.href = sums ? safeUrl(sums.browser_download_url, releaseUrl) : releaseUrl;
    releaseLink.href = releaseUrl;
    tableVersion.textContent = rel.tag_name;

    renderMatrix(rel, releaseUrl);
  }

  function syncActiveNav() {
    const hash = window.location.hash;
    navAnchors.forEach(function (link) {
      if (hash && link.getAttribute("href") === hash) {
        link.setAttribute("aria-current", "location");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  async function refreshReleases() {
    try {
      const res = await fetch("https://api.github.com/repos/" + REPO + "/releases?per_page=10");
      if (!res.ok) return;
      const data = await res.json();
      if (!Array.isArray(data) || data.length === 0) return;
      const valid = data.filter(function (r) {
        return (
          r &&
          typeof r.tag_name === "string" &&
          Array.isArray(r.assets) &&
          r.assets.some(function (a) {
            return typeof a.name === "string" && a.name.endsWith(".jar");
          })
        );
      });
      if (valid.length === 0) return;
      releases = valid;
      populateReleases();
      render();
    } catch (_err) {
      // Keep fallback release metadata if offline or rate-limited.
    }
  }

  releaseSelect.addEventListener("change", render);
  loaderSelect.addEventListener("change", render);
  mcSelect.addEventListener("change", render);
  window.addEventListener("hashchange", syncActiveNav);

  syncActiveNav();
  populateReleases();
  render();
  refreshReleases();
})();
