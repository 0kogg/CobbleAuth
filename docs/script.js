(function () {
				const REPO = "0kogg/CobbleAuth";
				const MC_VERSIONS = ["26.3", "26.2", "26.1.2"];
				const FALLBACK = [
					{
						tag_name: "v1.0.0",
						prerelease: false,
						html_url: "https://github.com/" + REPO + "/releases/tag/v1.0.0",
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
								browser_download_url: "https://github.com/" + REPO + "/releases/download/v1.0.0/" + name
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

			function findAsset(rel, loader, mc) {
				const assets = rel.assets || [];
				const ver = rel.tag_name.replace(/^v/, "");
				const exact = "cobbleauth-" + loader + "-" + ver + "+" + mc + ".jar";
				return assets.find(function (a) { return a.name === exact; }) ||
				assets.find(function (a) {
					return a.name.endsWith(".jar") &&
					!a.name.endsWith("-sources.jar") &&
					a.name.indexOf("-" + loader + "-") !== -1 &&
					a.name.indexOf("+" + mc + ".jar") !== -1;
				});
		}

		function render() {
			const rel = releases.find(function (r) { return r.tag_name === releaseSelect.value; }) || releases[0];
			const loader = loaderSelect.value;
			const mc = mcSelect.value;
			const match = findAsset(rel, loader, mc);

			if (match) {
				downloadBtn.href = match.browser_download_url;
				downloadBtn.textContent = "Download " + match.name;
			} else {
				downloadBtn.href = rel.html_url;
				downloadBtn.textContent = "View " + rel.tag_name + " on GitHub";
			}

			depLine.innerHTML = loader === "fabric"
			? "Requires Java 25+, Fabric Loader &ge;0.18.4, and Fabric API."
			: "Requires Java 25+ and NeoForge " + mc + ".x.";

			const sums = (rel.assets || []).find(function (a) { return a.name === "SHA256SUMS.txt"; });
			checksumsLink.href = sums ? sums.browser_download_url : rel.html_url;
			releaseLink.href = rel.html_url;
			tableVersion.textContent = rel.tag_name;

			matrixBody.innerHTML = MC_VERSIONS.map(function (v) {
				const fab = findAsset(rel, "fabric", v);
				const neo = findAsset(rel, "neoforge", v);
				return "<tr><td>" + v + "</td><td>" +
				(fab ? "<a href=\"" + fab.browser_download_url + "\">" + fab.name + "</a>" : "-") +
				"</td><td>" +
				(neo ? "<a href=\"" + neo.browser_download_url + "\">" + neo.name + "</a>" : "-") +
				"</td></tr>";
			}).join("");
	}

	function populateReleases() {
		releaseSelect.innerHTML = releases.map(function (r) {
			return "<option value=\"" + r.tag_name + "\">" + r.tag_name + (r.prerelease ? " (Beta)" : "") + "</option>";
	}).join("");
}

releaseSelect.addEventListener("change", render);
loaderSelect.addEventListener("change", render);
mcSelect.addEventListener("change", render);

populateReleases();
render();

fetch("https://api.github.com/repos/" + REPO + "/releases?per_page=10")
.then(function (res) { return res.ok ? res.json() : null; })
.then(function (data) {
	if (!Array.isArray(data) || data.length === 0) return;
	const valid = data.filter(function (r) {
		return Array.isArray(r.assets) && r.assets.some(function (a) { return a.name.endsWith(".jar"); });
	});
if (valid.length === 0) return;
releases = valid;
populateReleases();
render();
})
.catch(function () {});
})();
