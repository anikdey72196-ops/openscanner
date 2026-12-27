/* OpenScanner beginner web app — zero external dependencies, strict project checks. */
(function () {
  "use strict";

  const IGNORED_DIRS = new Set([
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".tox",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "dist",
    "build",
    "out",
    "target",
    ".gradle",
    ".idea",
    ".vscode",
    "__MACOSX",
    "graphify-out",
    "coverage",
    ".cache",
  ]);

  const IGNORED_FILES = new Set([".ds_store", "thumbs.db", "desktop.ini", ".gitkeep"]);

  const VIDEO_EXTS = new Set([
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".flv", ".wmv", ".m4v",
    ".3gp", ".3g2", ".mpg", ".mpeg", ".ogv", ".vob", ".mts", ".m2ts",
    ".asf", ".rm", ".rmvb",
  ]);

  const PHOTO_EXTS = new Set([
    ".jpg", ".jpeg", ".jpe", ".jfif", ".webp", ".bmp", ".heic", ".heif",
    ".avif", ".tif", ".tiff", ".raw", ".cr2", ".cr3", ".nef", ".arw",
    ".dng", ".orf", ".rw2", ".psd", ".ai", ".xcf",
  ]);

  const AUDIO_EXTS = new Set([
    ".mp3", ".wav", ".flac", ".aac", ".m4a", ".ogg", ".oga", ".opus",
    ".wma", ".aiff", ".amr",
  ]);

  const EXEC_EXTS = new Set([
    ".exe", ".dll", ".so", ".dylib", ".msi", ".dmg", ".apk", ".ipa",
    ".iso", ".deb", ".rpm", ".appimage", ".sys", ".com",
  ]);

  const CODE_EXTS = new Set([
    ".py", ".pyi", ".pyx", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".java", ".kt", ".kts", ".scala", ".groovy", ".c", ".h", ".cpp", ".cc",
    ".cxx", ".hpp", ".hh", ".hxx", ".cs", ".fs", ".vb", ".go", ".rs",
    ".rb", ".erb", ".php", ".swift", ".m", ".mm", ".dart", ".lua", ".r",
    ".jl", ".pl", ".pm", ".ex", ".exs", ".erl", ".hrl", ".clj", ".cljs",
    ".hs", ".ml", ".mli", ".zig", ".nim", ".sol", ".sql", ".graphql",
    ".gql", ".proto", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".html", ".htm", ".css", ".scss", ".sass", ".less", ".vue", ".svelte",
    ".astro", ".tf", ".hcl", ".v", ".sv", ".f90", ".f95",
  ]);

  const RASTER_EXTS = new Set([".png", ".gif"]);
  const ASSET_DIRS = new Set(["assets", "asset", "public", "static", "icons", "icon", "img"]);
  const CAMERA_RE = /^(img|dsc|pxl|vid|mov|dji|dcim|photo|selfie|screenshot|whatsapp[\s_-]?(image|video))[\s_-]*\d/i;

  const state = {
    lang: localStorage.getItem("openscanner_lang") === "hi" ? "hi" : "en",
    tab: "upload",
    serverStatus: null,
    projects: [],
    activeId: null,
    graph: null,
    selectedNodeId: null,
    symbolFilter: "",
    busy: false,
  };

  function msg(en, hi) {
    return state.lang === "hi" ? hi : en;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function extOf(name) {
    const idx = name.lastIndexOf(".");
    return idx >= 0 ? name.slice(idx).toLowerCase() : "";
  }

  function fmtBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function showBanner(text, kind) {
    const banner = document.getElementById("global-banner");
    banner.textContent = text;
    banner.className = "banner" + (kind ? ` is-${kind}` : "");
    banner.hidden = !text;
  }

  /* ---- API helper ---- */
  async function api(url, options) {
    const resp = await fetch(url, options);
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {
      data = {};
    }
    if (!resp.ok) {
      const err = new Error(data.error || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  /* ---- Binary signature sniffing (mirrors server ProjectValidator) ---- */
  function sniffBytes(bytes) {
    if (!bytes || bytes.length < 3) return null;
    const h = (i) => bytes[i];
    const ascii = (start, len) => {
      if (bytes.length < start + len) return "";
      let s = "";
      for (let i = 0; i < len; i++) s += String.fromCharCode(bytes[start + i]);
      return s;
    };

    if (bytes.length >= 12 && ascii(4, 4) === "ftyp") {
      const brand = ascii(8, 4);
      if (["heic", "heix", "hevc", "mif1", "msf1"].includes(brand)) return "HEIC image";
      if (["avif", "avis"].includes(brand)) return "AVIF image";
      if (brand === "M4A ") return "M4A audio";
      return "MP4/MOV video";
    }
    if (bytes.length >= 12 && ascii(0, 4) === "RIFF") {
      const sub = ascii(8, 4);
      if (sub === "WEBP") return "WebP image";
      if (sub === "AVI ") return "AVI video";
      if (sub === "WAVE") return "WAV audio";
    }
    if (h(0) === 0xff && h(1) === 0xd8 && h(2) === 0xff) return "JPEG image";
    if (bytes.length >= 8 && h(0) === 0x89 && ascii(1, 3) === "PNG") return "PNG image";
    if (bytes.length >= 6 && (ascii(0, 6) === "GIF87a" || ascii(0, 6) === "GIF89a")) return "GIF image";
    if (bytes.length >= 5 && ascii(0, 5) === "%PDF-") return "PDF document";
    if (bytes.length >= 4 && h(0) === 0x1a && h(1) === 0x45 && h(2) === 0xdf && h(3) === 0xa3) return "MKV/WebM video";
    if (bytes.length >= 4 && h(0) === 0x7f && ascii(1, 3) === "ELF") return "Linux executable";
    if (bytes.length >= 4 && ascii(0, 4) === "PK\x03\x04") return "ZIP archive";
    if (bytes.length >= 3 && ascii(0, 3) === "ID3") return "MP3 audio";
    if (bytes.length >= 4 && ascii(0, 4) === "fLaC") return "FLAC audio";
    if (bytes.length >= 4 && ascii(0, 4) === "OggS") return "OGG media";
    if (bytes.length >= 377 && h(0) === 0x47 && h(188) === 0x47 && h(376) === 0x47) return "MPEG-TS video";
    return null;
  }

  /* ---- Zero-dependency CRC32 + Store-ZIP builder for folder uploads ---- */
  const CRC_TABLE = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    CRC_TABLE[i] = c >>> 0;
  }

  function crc32(u8) {
    let c = 0xffffffff;
    for (let i = 0; i < u8.length; i++) {
      c = CRC_TABLE[(c ^ u8[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  function buildStoreZip(entries) {
    // entries: [{ path: "a/b.py", bytes: Uint8Array }]
    const encoder = new TextEncoder();
    const localParts = [];
    const centralParts = [];
    let offset = 0;

    for (const entry of entries) {
      const nameBytes = encoder.encode(entry.path);
      const data = entry.bytes;
      const crc = crc32(data);

      const lfh = new Uint8Array(30 + nameBytes.length);
      const lv = new DataView(lfh.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
      lv.setUint16(8, 0, true); // store (no compression)
      lv.setUint16(10, 0, true);
      lv.setUint16(12, 0, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, data.length, true);
      lv.setUint32(22, data.length, true);
      lv.setUint16(26, nameBytes.length, true);
      lv.setUint16(28, 0, true);
      lfh.set(nameBytes, 30);

      localParts.push(lfh, data);

      const cdh = new Uint8Array(46 + nameBytes.length);
      const cv = new DataView(cdh.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, 0, true);
      cv.setUint16(14, 0, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      cdh.set(nameBytes, 46);
      centralParts.push(cdh);

      offset += lfh.length + data.length;
    }

    let centralSize = 0;
    for (const part of centralParts) centralSize += part.length;

    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, entries.length, true);
    ev.setUint16(10, entries.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);

    return new Blob([...localParts, ...centralParts, eocd], { type: "application/zip" });
  }

  /* ---- Validation card renderer ---- */
  function renderValidationCard(mode, report, extraAction) {
    const panel = document.getElementById("validation-panel");
    clear(panel);
    panel.hidden = false;
    panel.className = "status-card " + (
      mode === "valid" ? "is-valid" : mode === "invalid" ? "is-invalid" : "is-working"
    );

    const heading =
      mode === "valid"
        ? msg("Project verified", "प्रोजेक्ट वेरिफाई हो गया")
        : mode === "invalid"
          ? msg("Upload rejected — not a valid code project", "अपलोड रिजेक्ट हुआ — यह सही कोड प्रोजेक्ट नहीं है")
          : msg("Checking project files...", "प्रोजेक्ट फ़ाइलें चेक हो रही हैं...");

    panel.appendChild(el("h3", "status-heading", heading));
    if (report && report.summary) {
      panel.appendChild(el("p", "status-summary", report.summary));
    }

    if (report && Array.isArray(report.reasons) && report.reasons.length > 1) {
      const list = el("ul", "issue-list");
      report.reasons.forEach((reason) => list.appendChild(el("li", "", reason)));
      panel.appendChild(list);
    }

    if (report && Array.isArray(report.issues) && report.issues.length > 0) {
      const shown = report.issues.slice(0, 12);
      const list = el("ul", "issue-list mono");
      shown.forEach((issue) => {
        const sizeLabel = issue.size_bytes != null ? ` (${fmtBytes(issue.size_bytes)})` : "";
        list.appendChild(el("li", "", `${issue.path}${sizeLabel} — ${issue.reason}`));
      });
      if (report.issues.length > shown.length) {
        list.appendChild(
          el("li", "", msg(
            `...and ${report.issues.length - shown.length} more issue(s).`,
            `...और ${report.issues.length - shown.length} समस्याएं।`
          ))
        );
      }
      panel.appendChild(list);
    }

    if (report && mode === "valid") {
      const stats = [];
      if (report.code_files != null) stats.push(`${report.code_files} code`);
      if (report.config_files) stats.push(`${report.config_files} config`);
      if (report.doc_files) stats.push(`${report.doc_files} docs`);
      if (report.allowed_assets && report.allowed_assets.length) {
        stats.push(`${report.allowed_assets.length} small icon(s)`);
      }
      if (report.ignored_files) stats.push(`${report.ignored_files} skipped`);
      if (stats.length) {
        panel.appendChild(el("p", "meta-line", stats.join("  ·  ")));
      }
    }

    if (extraAction) {
      const row = el("div", "button-row");
      row.style.marginTop = "14px";
      row.appendChild(extraAction);
      panel.appendChild(row);
    }
  }

  /* ---- Client-side folder validation + packaging ---- */
  function shouldIgnoreRelPath(relPath) {
    const parts = relPath.split("/").filter(Boolean);
    for (let i = 0; i < parts.length - 1; i++) {
      if (IGNORED_DIRS.has(parts[i]) || parts[i].toLowerCase() === "__macosx") return true;
    }
    const base = (parts[parts.length - 1] || "").toLowerCase();
    return IGNORED_FILES.has(base);
  }

  async function readFolderAndUpload(fileItems, folderName) {
    // fileItems: [{ relPath, file }]
    renderValidationCard("working", {
      summary: msg(
        `Inspecting ${fileItems.length} file(s) from ${folderName}...`,
        `${folderName} की ${fileItems.length} फ़ाइलें जांची जा रही हैं...`
      ),
    });

    const filtered = fileItems.filter((item) => !shouldIgnoreRelPath(item.relPath));
    const issues = [];
    const entries = [];
    let codeCount = 0;
    let totalBytes = 0;
    const maxTotal = (state.serverStatus?.limits?.max_archive_mb || 50) * 1024 * 1024;

    if (filtered.length === 0) {
      renderValidationCard("invalid", {
        summary: msg("Folder is empty.", "यह फ़ोल्डर खाली है।"),
        reasons: [msg("No project files found after skipping cache/OS folders.", "कोई प्रोजेक्ट फ़ाइल नहीं मिली।")],
        issues: [],
      });
      return;
    }

    if (filtered.length > 10000) {
      renderValidationCard("invalid", {
        summary: msg("Too many files in folder (>10,000).", "फ़ोल्डर में बहुत ज़्यादा फ़ाइलें हैं (>10,000)।"),
        reasons: [msg("Remove dependency/cache folders and try again.", "cache या dependency फ़ोल्डर हटाकर फिर प्रयास करें।")],
        issues: [],
      });
      return;
    }

    for (const item of filtered) {
      const ext = extOf(item.file.name);
      const parts = item.relPath.split("/");

      if (VIDEO_EXTS.has(ext)) {
        issues.push({
          path: item.relPath,
          size_bytes: item.file.size,
          reason: msg("Video files are not allowed.", "वीडियो फ़ाइल की अनुमति नहीं है।"),
        });
        continue;
      }
      if (PHOTO_EXTS.has(ext)) {
        issues.push({
          path: item.relPath,
          size_bytes: item.file.size,
          reason: msg("Photo/image files are not allowed.", "फोटो/इमेज फ़ाइल की अनुमति नहीं है।"),
        });
        continue;
      }
      if (AUDIO_EXTS.has(ext)) {
        issues.push({
          path: item.relPath,
          size_bytes: item.file.size,
          reason: msg("Audio files are not allowed.", "ऑडियो फ़ाइल की अनुमति नहीं है।"),
        });
        continue;
      }
      if (EXEC_EXTS.has(ext)) {
        issues.push({
          path: item.relPath,
          size_bytes: item.file.size,
          reason: msg("Executable/installer files are not allowed.", "exe/इंस्टॉलर फ़ाइल की अनुमति नहीं है।"),
        });
        continue;
      }

      if (RASTER_EXTS.has(ext)) {
        const inAsset = parts.slice(0, -1).some((p) => ASSET_DIRS.has(p.toLowerCase()));
        if (!inAsset || CAMERA_RE.test(item.file.name) || item.file.size > 256 * 1024) {
          issues.push({
            path: item.relPath,
            size_bytes: item.file.size,
            reason: msg(
              "Images are only allowed as small UI icons inside assets/, public/, or static/.",
              "इमेज सिर्फ छोटे UI आइकन के रूप में assets/, public/, या static/ में हो सकती है।"
            ),
          });
          continue;
        }
      }

      totalBytes += item.file.size;
      if (totalBytes > maxTotal) {
        issues.push({
          path: folderName,
          reason: msg(
            `Total project size exceeds ${fmtBytes(maxTotal)}.`,
            `प्रोजेक्ट का कुल साइज़ ${fmtBytes(maxTotal)} से ज़्यादा है।`
          ),
        });
        break;
      }

      const buf = new Uint8Array(await item.file.arrayBuffer());
      const detected = sniffBytes(buf.subarray(0, 512));
      if (detected && (CODE_EXTS.has(ext) || [".json", ".toml", ".md", ".txt", ".svg"].includes(ext))) {
        issues.push({
          path: item.relPath,
          size_bytes: item.file.size,
          reason: msg(
            `Disguised ${detected} inside '${ext}' file.`,
            `'${ext}' फ़ाइल के अंदर छिपी हुई ${detected} मिली।`
          ),
        });
        continue;
      }

      if (CODE_EXTS.has(ext)) codeCount++;
      entries.push({ path: item.relPath, bytes: buf });
    }

    if (issues.length > 0) {
      renderValidationCard("invalid", {
        summary: msg(
          `Blocked ${issues.length} non-project file(s). Remove them and try again.`,
          `${issues.length} अमान्य फ़ाइलें मिलीं। इन्हें हटाकर फिर अपलोड करें।`
        ),
        reasons: [],
        issues,
      });
      return;
    }

    if (codeCount === 0) {
      renderValidationCard("invalid", {
        summary: msg(
          "No source code files found in this folder.",
          "इस फ़ोल्डर में कोई सोर्स कोड फ़ाइल नहीं मिली।"
        ),
        reasons: [],
        issues: [],
      });
      return;
    }

    const zipBlob = buildStoreZip(entries);
    const zipName = `${folderName || "project"}.zip`;
    await uploadZipBlob(zipBlob, zipName);
  }

  async function uploadZipFile(file) {
    const ext = extOf(file.name);
    const headBuf = new Uint8Array(await file.slice(0, 512).arrayBuffer());
    const detected = sniffBytes(headBuf);

    if (detected && !detected.startsWith("ZIP")) {
      renderValidationCard("invalid", {
        summary: msg(
          `'${file.name}' is a ${detected}, not a project ZIP archive.`,
          `'${file.name}' असल में ${detected} है, प्रोजेक्ट ZIP नहीं।`
        ),
        issues: [{ path: file.name, size_bytes: file.size, reason: detected }],
      });
      return;
    }
    if (VIDEO_EXTS.has(ext) || PHOTO_EXTS.has(ext) || AUDIO_EXTS.has(ext) || EXEC_EXTS.has(ext)) {
      renderValidationCard("invalid", {
        summary: msg(
          `Media and non-project files like '${file.name}' are not allowed.`,
          `'${file.name}' जैसी मीडिया या अमान्य फ़ाइल स्वीकार नहीं है।`
        ),
        issues: [{ path: file.name, size_bytes: file.size, reason: ext }],
      });
      return;
    }

    await uploadZipBlob(file, file.name);
  }

  async function uploadZipBlob(blob, filename) {
    showBanner("", "");
    renderValidationCard("working", {
      summary: msg(
        `Verifying '${filename}' on the server...`,
        `सर्वर पर '${filename}' की जांच हो रही है...`
      ),
    });

    try {
      const data = await api("/api/projects/upload", {
        method: "POST",
        headers: {
          "Content-Type": "application/zip",
          "X-Filename": encodeURIComponent(filename),
        },
        body: blob,
      });
      const project = data.project;
      await refreshProjects(project.id);
      const scanBtn = el("button", "btn btn-primary", msg("Scan project now", "अभी स्कैन करें"));
      scanBtn.type = "button";
      scanBtn.addEventListener("click", async () => {
        setTab("explore");
        await buildActiveProject(false);
      });
      renderValidationCard("valid", project.validation, scanBtn);
      showBanner(
        msg(`Loaded verified project '${project.name}'.`, `सही प्रोजेक्ट '${project.name}' लोड हो गया।`),
        "ok"
      );
    } catch (err) {
      const val = err.payload && err.payload.validation;
      renderValidationCard("invalid", val || { summary: err.message, issues: [], reasons: [] });
    }
  }

  /* ---- Drag and drop folder traversal ---- */
  async function collectDroppedFiles(dataTransfer) {
    const items = Array.from(dataTransfer.items || []);
    if (items.length === 1 && items[0].kind === "file") {
      const entry = items[0].webkitGetAsEntry ? items[0].webkitGetAsEntry() : null;
      if (entry && entry.isFile) {
        return { kind: "single", file: items[0].getAsFile() };
      }
    }

    const collected = [];
    let rootName = "project";

    async function walkEntry(entry, prefix) {
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        collected.push({ relPath: prefix ? `${prefix}/${entry.name}` : entry.name, file });
        return;
      }
      if (entry.isDirectory) {
        if (IGNORED_DIRS.has(entry.name)) return;
        const reader = entry.createReader();
        const batch = [];
        while (true) {
          const chunk = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!chunk.length) break;
          batch.push(...chunk);
        }
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        for (const child of batch) {
          await walkEntry(child, nextPrefix);
        }
      }
    }

    const entries = items
      .map((item) => (item.webkitGetAsEntry ? item.webkitGetAsEntry() : null))
      .filter(Boolean);

    if (entries.length > 0) {
      if (entries.length === 1 && entries[0].isDirectory) {
        rootName = entries[0].name;
      }
      for (const entry of entries) {
        await walkEntry(entry, "");
      }
      return { kind: "folder", folderName: rootName, files: collected };
    }

    const rawFiles = Array.from(dataTransfer.files || []);
    if (rawFiles.length === 1) return { kind: "single", file: rawFiles[0] };
    return {
      kind: "folder",
      folderName: "dropped-project",
      files: rawFiles.map((file) => ({ relPath: file.webkitRelativePath || file.name, file })),
    };
  }

  /* ---- Tab navigation ---- */
  function setTab(tabName) {
    state.tab = tabName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("is-active", sec.dataset.view === tabName);
    });
    if (tabName === "explore" && state.graph && state.graph.built) {
      requestAnimationFrame(() => graphRenderer.resizeAndDraw());
    }
    renderViews();
  }

  /* ---- Safe DOM Markdown renderer (zero innerHTML) ---- */
  function appendInlineMarkdown(parent, text) {
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g;
    let last = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, match.index)));
      }
      const token = match[0];
      if (token.startsWith("**") && token.endsWith("**")) {
        parent.appendChild(el("strong", "", token.slice(2, -2)));
      } else if (token.startsWith("`") && token.endsWith("`")) {
        parent.appendChild(el("code", "", token.slice(1, -1)));
      } else if (token.startsWith("*") && token.endsWith("*")) {
        parent.appendChild(el("em", "", token.slice(1, -1)));
      }
      last = tokenRe.lastIndex;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function renderMarkdown(container, markdownText) {
    clear(container);
    const lines = String(markdownText || "").replace(/\r\n/g, "\n").split("\n");
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (line.trim().startsWith("```")) {
        const codeLines = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          codeLines.push(lines[i]);
          i++;
        }
        const pre = el("pre");
        pre.appendChild(el("code", "", codeLines.join("\n")));
        container.appendChild(pre);
        i++;
        continue;
      }
      if (!line.trim()) {
        i++;
        continue;
      }
      const hMatch = /^(#{1,3})\s+(.*)$/.exec(line);
      if (hMatch) {
        const tag = hMatch[1].length === 1 ? "h2" : "h3";
        const heading = el(tag);
        appendInlineMarkdown(heading, hMatch[2]);
        container.appendChild(heading);
        i++;
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        const ul = el("ul");
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          const li = el("li");
          appendInlineMarkdown(li, lines[i].replace(/^\s*[-*]\s+/, ""));
          ul.appendChild(li);
          i++;
        }
        container.appendChild(ul);
        continue;
      }
      if (/^\s*\d+\.\s+/.test(line)) {
        const ol = el("ol");
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          const li = el("li");
          appendInlineMarkdown(li, lines[i].replace(/^\s*\d+\.\s+/, ""));
          ol.appendChild(li);
          i++;
        }
        container.appendChild(ol);
        continue;
      }
      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^(#{1,3})\s+/.test(lines[i]) &&
        !/^\s*[-*]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i]) &&
        !lines[i].trim().startsWith("```")
      ) {
        paraLines.push(lines[i]);
        i++;
      }
      const p = el("p");
      appendInlineMarkdown(p, paraLines.join(" "));
      container.appendChild(p);
    }
  }

  /* ---- Interactive HTML5 Canvas dependency graph ---- */
  const graphRenderer = {
    canvas: null,
    ctx: null,
    nodes: [],
    edges: [],
    nodeMap: new Map(),
    scale: 1,
    tx: 0,
    ty: 0,
    dragging: false,
    moved: false,
    lastX: 0,
    lastY: 0,
    hoverId: null,

    init() {
      this.canvas = document.getElementById("graph-canvas");
      this.ctx = this.canvas.getContext("2d");

      this.canvas.addEventListener("pointerdown", (e) => {
        this.dragging = true;
        this.moved = false;
        this.lastX = e.clientX;
        this.lastY = e.clientY;
        this.canvas.setPointerCapture(e.pointerId);
      });

      this.canvas.addEventListener("pointermove", (e) => {
        const rect = this.canvas.getBoundingClientRect();
        const px = e.clientX - rect.left;
        const py = e.clientY - rect.top;
        if (this.dragging) {
          const dx = e.clientX - this.lastX;
          const dy = e.clientY - this.lastY;
          if (Math.abs(dx) + Math.abs(dy) > 2) this.moved = true;
          this.tx += dx;
          this.ty += dy;
          this.lastX = e.clientX;
          this.lastY = e.clientY;
          this.draw();
        } else {
          const hit = this.hitTest(px, py);
          const nextHover = hit ? hit.id : null;
          if (nextHover !== this.hoverId) {
            this.hoverId = nextHover;
            this.canvas.style.cursor = hit ? "pointer" : "grab";
            this.draw();
          }
        }
      });

      this.canvas.addEventListener("pointerup", (e) => {
        const wasMoved = this.moved;
        this.dragging = false;
        if (!wasMoved) {
          const rect = this.canvas.getBoundingClientRect();
          const hit = this.hitTest(e.clientX - rect.left, e.clientY - rect.top);
          state.selectedNodeId = hit ? hit.id : null;
          renderInspector();
          this.draw();
        }
      });

      this.canvas.addEventListener(
        "wheel",
        (e) => {
          e.preventDefault();
          const factor = e.deltaY < 0 ? 1.12 : 0.89;
          const next = Math.min(3.5, Math.max(0.35, this.scale * factor));
          const rect = this.canvas.getBoundingClientRect();
          const cx = e.clientX - rect.left;
          const cy = e.clientY - rect.top;
          this.tx = cx - (cx - this.tx) * (next / this.scale);
          this.ty = cy - (cy - this.ty) * (next / this.scale);
          this.scale = next;
          this.draw();
        },
        { passive: false }
      );

      window.addEventListener("resize", () => {
        if (state.tab === "explore" && state.graph?.built) {
          this.resizeAndDraw();
        }
      });
    },

    setData(canvasNodes, canvasEdges) {
      this.nodes = canvasNodes.map((n, idx) => {
        const angle = (idx / Math.max(1, canvasNodes.length)) * Math.PI * 2;
        const radius = 120 + (idx % 3) * 55;
        return {
          ...n,
          x: Math.cos(angle) * radius,
          y: Math.sin(angle) * radius,
          vx: 0,
          vy: 0,
          r: Math.min(18, 6 + Math.sqrt(n.degree || 0) * 2.1),
        };
      });
      this.nodeMap = new Map(this.nodes.map((n) => [n.id, n]));
      this.edges = canvasEdges.filter((e) => this.nodeMap.has(e.source) && this.nodeMap.has(e.target));
      this.runLayout();
      this.resetView();
    },

    runLayout() {
      const n = this.nodes.length;
      if (!n) return;
      const iters = n > 60 ? 90 : 140;
      for (let step = 0; step < iters; step++) {
        for (let i = 0; i < n; i++) {
          const a = this.nodes[i];
          a.vx *= 0.82;
          a.vy *= 0.82;
          // gentle gravity to origin
          a.vx -= a.x * 0.015;
          a.vy -= a.y * 0.015;
          for (let j = i + 1; j < n; j++) {
            const b = this.nodes[j];
            let dx = a.x - b.x;
            let dy = a.y - b.y;
            let d2 = dx * dx + dy * dy + 16;
            const force = 1900 / d2;
            const fx = dx * force * 0.09;
            const fy = dy * force * 0.09;
            a.vx += fx;
            a.vy += fy;
            b.vx -= fx;
            b.vy -= fy;
          }
        }
        for (const e of this.edges) {
          const a = this.nodeMap.get(e.source);
          const b = this.nodeMap.get(e.target);
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const target = 92;
          const pull = (dist - target) * 0.032;
          const fx = (dx / dist) * pull;
          const fy = (dy / dist) * pull;
          a.vx += fx;
          a.vy += fy;
          b.vx -= fx;
          b.vy -= fy;
        }
        for (const node of this.nodes) {
          node.x += Math.max(-18, Math.min(18, node.vx));
          node.y += Math.max(-18, Math.min(18, node.vy));
        }
      }
    },

    resetView() {
      const rect = this.canvas.getBoundingClientRect();
      const w = rect.width || 680;
      const h = rect.height || 440;
      if (!this.nodes.length) {
        this.scale = 1;
        this.tx = w / 2;
        this.ty = h / 2;
        this.draw();
        return;
      }
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      for (const node of this.nodes) {
        minX = Math.min(minX, node.x - 24);
        maxX = Math.max(maxX, node.x + 24);
        minY = Math.min(minY, node.y - 24);
        maxY = Math.max(maxY, node.y + 24);
      }
      const spanX = Math.max(100, maxX - minX);
      const spanY = Math.max(100, maxY - minY);
      this.scale = Math.min(1.35, Math.max(0.45, Math.min((w - 80) / spanX, (h - 70) / spanY)));
      this.tx = w / 2 - ((minX + maxX) / 2) * this.scale;
      this.ty = h / 2 - ((minY + maxY) / 2) * this.scale;
      this.resizeAndDraw();
    },

    resizeAndDraw() {
      const dpr = window.devicePixelRatio || 1;
      const rect = this.canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      this.canvas.width = Math.round(rect.width * dpr);
      this.canvas.height = Math.round(rect.height * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.draw();
    },

    hitTest(px, py) {
      const wx = (px - this.tx) / this.scale;
      const wy = (py - this.ty) / this.scale;
      for (let i = this.nodes.length - 1; i >= 0; i--) {
        const n = this.nodes[i];
        const dx = wx - n.x;
        const dy = wy - n.y;
        const hitR = n.r + 6 / this.scale;
        if (dx * dx + dy * dy <= hitR * hitR) return n;
      }
      return null;
    },

    zoomBy(factor) {
      const rect = this.canvas.getBoundingClientRect();
      const cx = (rect.width || 600) / 2;
      const cy = (rect.height || 440) / 2;
      const next = Math.min(3.5, Math.max(0.35, this.scale * factor));
      this.tx = cx - (cx - this.tx) * (next / this.scale);
      this.ty = cy - (cy - this.ty) * (next / this.scale);
      this.scale = next;
      this.draw();
    },

    draw() {
      const ctx = this.ctx;
      const rect = this.canvas.getBoundingClientRect();
      const w = rect.width || 680;
      const h = rect.height || 440;
      ctx.clearRect(0, 0, w, h);

      ctx.save();
      ctx.translate(this.tx, this.ty);
      ctx.scale(this.scale, this.scale);

      const focusId = this.hoverId || state.selectedNodeId;
      const connected = new Set();
      if (focusId) {
        connected.add(focusId);
        for (const e of this.edges) {
          if (e.source === focusId) connected.add(e.target);
          if (e.target === focusId) connected.add(e.source);
        }
      }

      // Edges
      for (const e of this.edges) {
        const a = this.nodeMap.get(e.source);
        const b = this.nodeMap.get(e.target);
        const active = focusId && (e.source === focusId || e.target === focusId);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.strokeStyle = active ? "#0f6b66" : focusId ? "rgba(218, 211, 197, 0.45)" : "#cbc3b4";
        ctx.lineWidth = active ? 1.8 / this.scale : 1 / this.scale;
        ctx.stroke();
      }

      // Nodes
      ctx.font = `${Math.max(10, 11.5 / Math.sqrt(this.scale))}px "Segoe UI", system-ui, sans-serif`;
      ctx.textAlign = "center";
      ctx.textBaseline = "top";

      for (const node of this.nodes) {
        const isSelected = node.id === state.selectedNodeId;
        const isHovered = node.id === this.hoverId;
        const isDimmed = focusId && !connected.has(node.id);

        ctx.beginPath();
        ctx.arc(node.x, node.y, node.r, 0, Math.PI * 2);
        if (isSelected || isHovered) {
          ctx.fillStyle = "#0f6b66";
        } else if (isDimmed) {
          ctx.fillStyle = "#e3ddd1";
        } else {
          ctx.fillStyle = node.degree >= 6 ? "#17181c" : "#5a6b69";
        }
        ctx.fill();
        ctx.lineWidth = isSelected ? 2.5 / this.scale : 1.2 / this.scale;
        ctx.strokeStyle = isSelected ? "#0b534f" : "#ffffff";
        ctx.stroke();

        const shouldLabel =
          isSelected || isHovered || !isDimmed && (this.nodes.length <= 36 || node.degree >= 4 || this.scale >= 1.2);
        if (shouldLabel) {
          const shortLabel = node.label.length > 22 ? node.label.slice(0, 20) + "…" : node.label;
          ctx.fillStyle = isDimmed ? "#a29d93" : "#17181c";
          ctx.fillText(shortLabel, node.x, node.y + node.r + 4 / this.scale);
        }
      }

      ctx.restore();
    },
  };

  /* ---- Data loading & actions ---- */
  function getActiveProject() {
    return state.projects.find((p) => p.id === state.activeId) || null;
  }

  async function loadServerStatus() {
    const status = await api("/api/status");
    state.serverStatus = status;
    renderStatusLedger();
    if (!status.llm_configured) {
      document.getElementById("ask-raw-toggle").checked = true;
      document.getElementById("path-raw-toggle").checked = true;
    }
  }

  async function refreshProjects(selectId) {
    const data = await api("/api/projects");
    state.projects = data.projects || [];
    if (selectId && state.projects.some((p) => p.id === selectId)) {
      state.activeId = selectId;
    } else if (!state.projects.some((p) => p.id === state.activeId)) {
      state.activeId = state.projects.length ? state.projects[0].id : null;
    }
    if (state.activeId) {
      await loadActiveGraph();
    } else {
      state.graph = null;
      state.selectedNodeId = null;
    }
    renderViews();
  }

  async function loadActiveGraph() {
    if (!state.activeId) {
      state.graph = null;
      return;
    }
    const graph = await api(`/api/projects/${state.activeId}/graph`);
    state.graph = graph;
    state.selectedNodeId = null;
    if (graph.built) {
      graphRenderer.setData(graph.canvas_nodes || [], graph.canvas_edges || []);
    }
  }

  async function buildActiveProject(update) {
    const project = getActiveProject();
    if (!project || state.busy) return;
    state.busy = true;
    const buildBtn = document.getElementById("btn-build-graph");
    const updBtn = document.getElementById("btn-update-graph");
    buildBtn.disabled = true;
    updBtn.disabled = true;
    showBanner(
      msg(`Scanning '${project.name}' with Graph engine...`, `Graph इंजन से '${project.name}' स्कैन हो रहा है...`),
      ""
    );

    try {
      const data = await api(`/api/projects/${project.id}/build`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ update: Boolean(update) }),
      });
      state.graph = data.graph;
      const idx = state.projects.findIndex((p) => p.id === project.id);
      if (idx >= 0) state.projects[idx] = data.project;
      if (state.graph.built) {
        graphRenderer.setData(state.graph.canvas_nodes || [], state.graph.canvas_edges || []);
      }
      showBanner(
        msg(
          `Scan complete: ${data.graph.stats.node_count} symbols and ${data.graph.stats.edge_count} connections mapped.`,
          `स्कैन पूरा हुआ: ${data.graph.stats.node_count} सिंबल और ${data.graph.stats.edge_count} कनेक्शन मिले।`
        ),
        "ok"
      );
      renderViews();
    } catch (err) {
      showBanner(err.message, "error");
    } finally {
      state.busy = false;
      buildBtn.disabled = false;
      updBtn.disabled = false;
    }
  }

  async function deleteActiveProject(projectId) {
    const id = projectId || state.activeId;
    if (!id) return;
    const project = state.projects.find((p) => p.id === id);
    const dialog = document.getElementById("delete-dialog");
    const copy = document.getElementById("delete-dialog-copy");
    if (project && project.source_kind === "local") {
      copy.textContent = msg(
        `Remove '${project.name}' from OpenScanner and delete its cached graph? Your original folder on disk will NOT be touched.`,
        `क्या '${project.name}' को OpenScanner से हटाना है? आपके कंप्यूटर का असली फ़ोल्डर नहीं मिटेगा।`
      );
    } else {
      copy.textContent = msg(
        `Remove '${project ? project.name : id}' and its cached graph from OpenScanner?`,
        `क्या '${project ? project.name : id}' और उसका कैश्ड ग्राफ हटाना है?`
      );
    }
    const confirmed = await new Promise((resolve) => {
      dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true });
      dialog.showModal();
    });
    if (!confirmed) return;

    try {
      await api(`/api/projects/${id}`, { method: "DELETE" });
      showBanner(msg("Project removed.", "प्रोजेक्ट हटा दिया गया।"), "ok");
      await refreshProjects();
    } catch (err) {
      showBanner(err.message, "error");
    }
  }

  /* ---- Rendering ---- */
  function renderStatusLedger() {
    const status = state.serverStatus;
    if (!status) return;
    document.getElementById("env-graph-status").textContent = status.graph_available
      ? msg("Ready", "तैयार")
      : msg("Missing", "नहीं मिला");
    document.getElementById("env-llm-status").textContent = status.llm_configured
      ? `${status.llm_provider ? status.llm_provider + " · " : ""}${status.llm_model}`
      : msg("Offline mode", "ऑफ़लाइन मोड");
    document.getElementById("rules-limit-value").textContent = msg(
      `${status.limits.max_archive_mb} MB ZIP max, ${status.limits.max_extracted_mb} MB extracted max.`,
      `अधिकतम ${status.limits.max_archive_mb} MB ZIP, एक्सट्रैक्ट के बाद ${status.limits.max_extracted_mb} MB।`
    );
  }

  function renderProjectList() {
    const list = document.getElementById("project-list");
    const count = document.getElementById("saved-projects-count");
    clear(list);
    count.textContent = String(state.projects.length);

    if (!state.projects.length) {
      list.appendChild(
        el("p", "project-empty", msg(
          "No projects loaded yet. Upload a folder or ZIP, or click Try sample project.",
          "अभी कोई प्रोजेक्ट लोड नहीं है। फ़ोल्डर या ZIP चुनें, या सैंपल प्रोजेक्ट चलाएं।"
        ))
      );
      return;
    }

    for (const p of state.projects) {
      const row = el("div", "project-row" + (p.id === state.activeId ? " is-selected" : ""));
      const info = el("div");
      info.appendChild(el("p", "project-name", p.name));
      const metaParts = [
        p.source_kind === "sample" ? msg("sample", "सैंपल") : p.source_kind,
        msg(`${p.validation.code_files} code files`, `${p.validation.code_files} कोड फ़ाइलें`),
      ];
      if (p.built) {
        metaParts.push(msg(`${p.node_count} symbols`, `${p.node_count} सिंबल`));
      } else {
        metaParts.push(msg("not scanned yet", "अभी स्कैन नहीं हुआ"));
      }
      info.appendChild(el("p", "project-meta", metaParts.join(" · ")));

      const actions = el("div", "button-row");
      const openBtn = el(
        "button",
        "btn btn-sm " + (p.id === state.activeId ? "btn-primary" : "btn-secondary"),
        p.built ? msg("Explore", "देखें") : msg("Open & scan", "खोलें")
      );
      openBtn.type = "button";
      openBtn.addEventListener("click", async () => {
        state.activeId = p.id;
        await loadActiveGraph();
        setTab("explore");
      });

      const delBtn = el("button", "btn btn-sm btn-quiet", msg("Remove", "हटाएं"));
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteActiveProject(p.id));

      actions.append(openBtn, delBtn);
      row.append(info, actions);
      list.appendChild(row);
    }
  }

  function renderInspector() {
    const container = document.getElementById("node-inspector");
    clear(container);
    const graph = state.graph;
    if (!graph || !graph.built) return;

    const selected = state.selectedNodeId
      ? (graph.symbols || []).find((n) => n.id === state.selectedNodeId) ||
        (graph.canvas_nodes || []).find((n) => n.id === state.selectedNodeId)
      : null;

    if (!selected) {
      container.appendChild(el("h2", "panel-heading", msg("Most connected symbols", "सबसे ज़्यादा जुड़े सिंबल")));
      container.appendChild(el("p", "panel-copy", msg(
        "Start with these central parts of the codebase to understand how everything links together.",
        "प्रोजेक्ट कैसे काम करता है, यह समझने के लिए इन मुख्य हिस्सों से शुरुआत करें।"
      )));
      const ul = el("ul", "hub-list");
      (graph.top_hubs || []).forEach((node) => {
        const li = el("li", "hub-item");
        const btn = el("button", "hub-btn");
        btn.type = "button";
        btn.appendChild(el("span", "mono", node.label));
        btn.appendChild(el("span", "hub-count", String(node.degree)));
        btn.addEventListener("click", () => {
          state.selectedNodeId = node.id;
          renderInspector();
          graphRenderer.draw();
        });
        li.appendChild(btn);
        ul.appendChild(li);
      });
      container.appendChild(ul);
      return;
    }

    container.appendChild(el("h2", "panel-heading mono", selected.label));
    const dl = el("dl", "inspector-meta");
    const addMeta = (k, v) => {
      const wrap = el("div");
      wrap.appendChild(el("dt", "", k));
      wrap.appendChild(el("dd", "mono", v));
      dl.appendChild(wrap);
    };
    if (selected.file) addMeta(msg("File", "फ़ाइल"), selected.file);
    addMeta(msg("Type", "टाइप"), selected.kind || "symbol");
    addMeta(
      msg("Connections", "कनेक्शन"),
      `${selected.degree} (${selected.in_degree} in / ${selected.out_degree} out)`
    );
    if (selected.community !== null && selected.community !== undefined) {
      addMeta(msg("Group", "ग्रुप"), String(selected.community));
    }
    container.appendChild(dl);

    const actions = el("div", "button-row");
    const askBtn = el("button", "btn btn-primary btn-sm", msg("Ask about this", "इसके बारे में पूछें"));
    askBtn.type = "button";
    askBtn.addEventListener("click", () => {
      document.getElementById("input-question").value = msg(
        `How does ${selected.label} work and what does it connect to?`,
        `${selected.label} कैसे काम करता है और किससे जुड़ा है?`
      );
      setTab("ask");
    });

    const pathBtn = el("button", "btn btn-secondary btn-sm", msg("Use in Path", "पाथ में डालें"));
    pathBtn.type = "button";
    pathBtn.addEventListener("click", () => {
      document.getElementById("input-path-source").value = selected.label;
      setTab("path");
    });

    const clearBtn = el("button", "btn btn-quiet btn-sm", msg("Back to hubs", "वापस लिस्ट"));
    clearBtn.type = "button";
    clearBtn.addEventListener("click", () => {
      state.selectedNodeId = null;
      renderInspector();
      graphRenderer.draw();
    });

    actions.append(askBtn, pathBtn, clearBtn);
    container.appendChild(actions);
  }

  function renderSymbolTable() {
    const tbody = document.getElementById("symbol-table-body");
    clear(tbody);
    const graph = state.graph;
    if (!graph || !graph.built) return;
    const q = state.symbolFilter.trim().toLowerCase();
    const rows = (graph.symbols || [])
      .filter((s) => !q || s.label.toLowerCase().includes(q) || s.file.toLowerCase().includes(q))
      .slice(0, 120);

    if (!rows.length) {
      const tr = el("tr");
      const td = el("td", "", msg("No symbols match that filter.", "इस खोज से कोई सिंबल नहीं मिला।"));
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const s of rows) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", s.label));
      tr.appendChild(el("td", "mono", s.file || "—"));
      tr.appendChild(el("td", "", s.kind || "symbol"));
      tr.appendChild(el("td", "num mono", String(s.degree)));

      const actTd = el("td");
      const askLink = el("button", "link-btn", msg("Ask", "पूछें"));
      askLink.type = "button";
      askLink.addEventListener("click", () => {
        document.getElementById("input-question").value = `Explain ${s.label} in ${s.file || "this project"}.`;
        setTab("ask");
      });
      const fromLink = el("button", "link-btn", msg("From", "से"));
      fromLink.type = "button";
      fromLink.addEventListener("click", () => {
        document.getElementById("input-path-source").value = s.label;
        setTab("path");
      });
      const toLink = el("button", "link-btn", msg("To", "तक"));
      toLink.type = "button";
      toLink.addEventListener("click", () => {
        document.getElementById("input-path-target").value = s.label;
        setTab("path");
      });
      actTd.append(askLink, fromLink, toLink);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderDatalistAndStarters() {
    const datalist = document.getElementById("symbol-datalist");
    clear(datalist);
    const starters = document.getElementById("ask-starters");
    clear(starters);
    if (!state.graph || !state.graph.built) return;

    const seen = new Set();
    for (const s of state.graph.symbols || []) {
      if (seen.has(s.label)) continue;
      seen.add(s.label);
      const opt = document.createElement("option");
      opt.value = s.label;
      if (s.file) opt.label = s.file;
      datalist.appendChild(opt);
      if (seen.size >= 400) break;
    }

    const top = state.graph.top_hubs || [];
    const suggestions = [];
    if (top[0]) {
      suggestions.push(
        msg(`What is the role of ${top[0].label}?`, `${top[0].label} का क्या काम है?`)
      );
    }
    if (top[1]) {
      suggestions.push(
        msg(`How does ${top[1].label} connect to other files?`, `${top[1].label} बाकी फ़ाइलों से कैसे जुड़ता है?`)
      );
    }
    suggestions.push(
      msg("Give me a beginner overview of how this project is organized.", "इस प्रोजेक्ट का स्ट्रक्चर आसान भाषा में समझाएं।")
    );

    suggestions.forEach((text) => {
      const btn = el("button", "starter-btn", text);
      btn.type = "button";
      btn.addEventListener("click", () => {
        document.getElementById("input-question").value = text;
      });
      starters.appendChild(btn);
    });
  }

  function renderViews() {
    renderProjectList();

    const project = getActiveProject();
    const label = document.getElementById("active-project-label");
    if (project) {
      label.textContent = project.name;
      label.hidden = false;
    } else {
      label.hidden = true;
    }

    // Explore view
    const exploreEmpty = document.getElementById("explore-empty");
    const exploreContent = document.getElementById("explore-content");
    if (!project) {
      exploreEmpty.hidden = false;
      exploreContent.hidden = true;
    } else {
      exploreEmpty.hidden = true;
      exploreContent.hidden = false;
      document.getElementById("explore-project-name").textContent = project.name;
      document.getElementById("explore-project-meta").textContent = project.validation.summary;

      const built = Boolean(state.graph && state.graph.built);
      document.getElementById("btn-update-graph").hidden = !built;
      document.getElementById("btn-build-graph").textContent = built
        ? msg("Full re-scan", "पूरा फिर स्कैन")
        : msg("Scan project", "प्रोजेक्ट स्कैन करें");
      document.getElementById("explore-built-body").hidden = !built;
      document.getElementById("explore-unbuilt-callout").hidden = built;
      document.getElementById("symbols-section").hidden = !built;
      document.getElementById("report-details").hidden = !(built && state.graph.report_markdown);

      const stats = built ? state.graph.stats : { file_count: 0, node_count: 0, edge_count: 0, community_count: 0 };
      document.getElementById("metric-files").textContent = String(stats.file_count);
      document.getElementById("metric-nodes").textContent = String(stats.node_count);
      document.getElementById("metric-edges").textContent = String(stats.edge_count);
      document.getElementById("metric-communities").textContent = String(stats.community_count);

      if (built) {
        renderInspector();
        renderSymbolTable();
        if (state.graph.report_markdown) {
          renderMarkdown(document.getElementById("report-markdown"), state.graph.report_markdown);
        }
        if (state.graph.truncated_canvas) {
          document.getElementById("canvas-caption").textContent = msg(
            `Showing top ${state.graph.canvas_nodes.length} most-connected symbols.`,
            `सबसे ज़्यादा जुड़े ${state.graph.canvas_nodes.length} सिंबल दिखाए जा रहे हैं।`
          );
        }
      }
    }

    // Ask & Path views
    const hasBuilt = Boolean(project && state.graph && state.graph.built);
    document.getElementById("ask-empty").hidden = hasBuilt;
    document.getElementById("ask-content").hidden = !hasBuilt;
    document.getElementById("path-empty").hidden = hasBuilt;
    document.getElementById("path-content").hidden = !hasBuilt;

    if (hasBuilt) {
      const subText = msg(
        `Project: ${project.name} (${state.graph.stats.node_count} symbols)`,
        `प्रोजेक्ट: ${project.name} (${state.graph.stats.node_count} सिंबल)`
      );
      document.getElementById("ask-project-subtitle").textContent = subText;
      document.getElementById("path-project-subtitle").textContent = subText;

      const noLlm = Boolean(state.serverStatus && !state.serverStatus.llm_configured);
      const llmNoteText = msg(
        "No LLM_API_KEY is set on this server, so Offline graph output is selected automatically. Add LLM_API_KEY in .env to enable AI prose explanations.",
        "इस सर्वर पर LLM_API_KEY सेट नहीं है, इसलिए ऑफ़लाइन ग्राफ मोड चुना गया है। AI जवाब के लिए .env में LLM_API_KEY जोड़ें।"
      );
      const askNote = document.getElementById("ask-llm-note");
      const pathNote = document.getElementById("path-llm-note");
      askNote.textContent = llmNoteText;
      pathNote.textContent = llmNoteText;
      askNote.hidden = !noLlm;
      pathNote.hidden = !noLlm;

      renderDatalistAndStarters();
    }
  }

  /* ---- Wire UI events ---- */
  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => setTab(btn.dataset.tab));
    });
    document.querySelectorAll("[data-goto]").forEach((btn) => {
      btn.addEventListener("click", () => setTab(btn.dataset.goto));
    });
    document.getElementById("brand-link").addEventListener("click", (e) => {
      e.preventDefault();
      setTab("upload");
    });

    document.getElementById("lang-toggle").addEventListener("click", () => {
      state.lang = state.lang === "hi" ? "en" : "hi";
      localStorage.setItem("openscanner_lang", state.lang);
      window.OPENSCANNER_I18N.apply(state.lang);
      renderStatusLedger();
      renderViews();
    });

    // Folder & ZIP inputs
    const folderInput = document.getElementById("input-folder");
    const zipInput = document.getElementById("input-zip");
    document.getElementById("btn-choose-folder").addEventListener("click", () => folderInput.click());
    document.getElementById("btn-choose-zip").addEventListener("click", () => zipInput.click());

    folderInput.addEventListener("change", async () => {
      const files = Array.from(folderInput.files || []);
      folderInput.value = "";
      if (!files.length) return;
      const firstRel = files[0].webkitRelativePath || files[0].name;
      const rootName = firstRel.includes("/") ? firstRel.split("/")[0] : "project";
      await readFolderAndUpload(
        files.map((file) => ({ relPath: file.webkitRelativePath || file.name, file })),
        rootName
      );
    });

    zipInput.addEventListener("change", async () => {
      const file = zipInput.files && zipInput.files[0];
      zipInput.value = "";
      if (!file) return;
      await uploadZipFile(file);
    });

    // Drag and drop
    const dz = document.getElementById("dropzone");
    ["dragenter", "dragover"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.add("is-dragover");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.remove("is-dragover");
      });
    });
    dz.addEventListener("drop", async (e) => {
      const payload = await collectDroppedFiles(e.dataTransfer);
      if (payload.kind === "single" && payload.file) {
        await uploadZipFile(payload.file);
      } else if (payload.kind === "folder") {
        await readFolderAndUpload(payload.files, payload.folderName);
      }
    });

    // Sample project
    document.getElementById("btn-load-sample").addEventListener("click", async () => {
      showBanner("", "");
      renderValidationCard("working", {
        summary: msg("Loading built-in sample project...", "सैंपल प्रोजेक्ट लोड हो रहा है..."),
      });
      try {
        const data = await api("/api/projects/sample", { method: "POST" });
        await refreshProjects(data.project.id);
        setTab("explore");
        if (!data.project.built) {
          await buildActiveProject(false);
        }
      } catch (err) {
        renderValidationCard("invalid", { summary: err.message });
      }
    });

    // Local folder path form
    document.getElementById("form-local-path").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("input-local-path");
      const rawPath = input.value.trim();
      if (!rawPath) return;
      showBanner("", "");
      renderValidationCard("working", {
        summary: msg("Checking local folder...", "लोकल फ़ोल्डर चेक हो रहा है..."),
      });
      try {
        const data = await api("/api/projects/add-local", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: rawPath }),
        });
        await refreshProjects(data.project.id);
        const scanBtn = el("button", "btn btn-primary", msg("Scan project now", "अभी स्कैन करें"));
        scanBtn.type = "button";
        scanBtn.addEventListener("click", async () => {
          setTab("explore");
          await buildActiveProject(false);
        });
        renderValidationCard("valid", data.project.validation, scanBtn);
        showBanner(
          msg(`Verified local project '${data.project.name}'.`, `लोकल प्रोजेक्ट '${data.project.name}' वेरिफाई हो गया।`),
          "ok"
        );
      } catch (err) {
        const val = err.payload && err.payload.validation;
        renderValidationCard("invalid", val || { summary: err.message, issues: [], reasons: [] });
      }
    });

    // Explore buttons
    document.getElementById("btn-build-graph").addEventListener("click", () => buildActiveProject(false));
    document.getElementById("btn-update-graph").addEventListener("click", () => buildActiveProject(true));
    document.getElementById("btn-delete-project").addEventListener("click", () => deleteActiveProject());
    document.getElementById("btn-zoom-in").addEventListener("click", () => graphRenderer.zoomBy(1.25));
    document.getElementById("btn-zoom-out").addEventListener("click", () => graphRenderer.zoomBy(0.8));
    document.getElementById("btn-zoom-reset").addEventListener("click", () => graphRenderer.resetView());

    document.getElementById("symbol-search").addEventListener("input", (e) => {
      state.symbolFilter = e.target.value;
      renderSymbolTable();
    });

    // Ask form
    document.getElementById("form-ask").addEventListener("submit", async (e) => {
      e.preventDefault();
      const project = getActiveProject();
      if (!project) return;
      const question = document.getElementById("input-question").value.trim();
      const raw = document.getElementById("ask-raw-toggle").checked;
      if (!question) {
        showBanner(msg("Type a question first.", "पहले एक सवाल लिखें।"), "error");
        return;
      }

      const btn = document.getElementById("btn-ask-submit");
      btn.disabled = true;
      showBanner("", "");
      try {
        const data = await api(`/api/projects/${project.id}/ask`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ question, raw }),
        });
        const panel = document.getElementById("ask-result");
        panel.hidden = false;
        const expEl = document.getElementById("ask-explanation");
        const rawEl = document.getElementById("ask-raw-output");
        const subRaw = document.getElementById("ask-sub-raw");
        if (data.explanation) {
          expEl.hidden = false;
          rawEl.hidden = true;
          renderMarkdown(expEl, data.explanation);
          subRaw.hidden = !data.raw_output;
          document.getElementById("ask-sub-raw-text").textContent = data.raw_output || "";
        } else {
          expEl.hidden = true;
          subRaw.hidden = true;
          rawEl.hidden = false;
          rawEl.textContent = data.raw_output || msg("No matching nodes found.", "कोई मिलता हुआ नोड नहीं मिला।");
        }
      } catch (err) {
        showBanner(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    // Path form
    document.getElementById("btn-swap-path").addEventListener("click", () => {
      const s = document.getElementById("input-path-source");
      const t = document.getElementById("input-path-target");
      const tmp = s.value;
      s.value = t.value;
      t.value = tmp;
    });

    document.getElementById("form-path").addEventListener("submit", async (e) => {
      e.preventDefault();
      const project = getActiveProject();
      if (!project) return;
      const source = document.getElementById("input-path-source").value.trim();
      const target = document.getElementById("input-path-target").value.trim();
      const raw = document.getElementById("path-raw-toggle").checked;
      if (!source || !target) {
        showBanner(msg("Enter both a starting symbol and a target symbol.", "शुरुआती और अंतिम दोनों सिंबल लिखें।"), "error");
        return;
      }

      const btn = document.getElementById("btn-path-submit");
      btn.disabled = true;
      showBanner("", "");
      try {
        const data = await api(`/api/projects/${project.id}/path`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ source, target, raw }),
        });
        const panel = document.getElementById("path-result");
        panel.hidden = false;
        const hopList = document.getElementById("hop-chain");
        clear(hopList);
        if (Array.isArray(data.hops) && data.hops.length > 0) {
          hopList.hidden = false;
          data.hops.forEach((hop, idx) => {
            const li = el("li", "hop-item");
            li.appendChild(el("span", "hop-index", String(idx + 1).padStart(2, "0")));
            const body = el("div", "hop-main");
            body.appendChild(el("strong", "mono", hop.source));
            body.appendChild(el("span", "hop-rel", `-> ${hop.relation} ->`));
            body.appendChild(el("strong", "mono", hop.target));
            li.appendChild(body);
            hopList.appendChild(li);
          });
        } else {
          hopList.hidden = true;
        }

        const expEl = document.getElementById("path-explanation");
        const rawEl = document.getElementById("path-raw-output");
        const subRaw = document.getElementById("path-sub-raw");
        if (data.explanation) {
          expEl.hidden = false;
          rawEl.hidden = true;
          renderMarkdown(expEl, data.explanation);
          subRaw.hidden = !data.raw_output;
          document.getElementById("path-sub-raw-text").textContent = data.raw_output || "";
        } else {
          expEl.hidden = true;
          subRaw.hidden = hopList.hidden;
          rawEl.hidden = !hopList.hidden;
          rawEl.textContent = data.raw_output || "";
          document.getElementById("path-sub-raw-text").textContent = data.raw_output || "";
        }
      } catch (err) {
        showBanner(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function init() {
    window.OPENSCANNER_I18N.apply(state.lang);
    graphRenderer.init();
    bindEvents();
    try {
      await loadServerStatus();
      await refreshProjects();
    } catch (err) {
      showBanner(err.message, "error");
    }
  }

  init();
})();
