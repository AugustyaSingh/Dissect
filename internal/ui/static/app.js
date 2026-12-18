(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const MAX_ROWS = 500;
  let currentReport = null;
  let treemapRects = [];
  let hexOffset = 0;
  let hexTotal = 0;
  const HEX_PAGE = 256;

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") {
          node.className = v;
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(msg) {
    const box = $("error-box");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function hideError() {
    $("error-box").classList.add("hidden");
    $("error-box").textContent = "";
  }

  function verdictClass(v) {
    const s = String(v || "").toUpperCase();
    if (s === "HIGH RISK") return "high";
    if (s === "SUSPICIOUS") return "suspicious";
    if (s === "LOW") return "low";
    if (s === "CLEAN") return "clean";
    return "unknown";
  }

  function fmtBytes(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(2) + " MB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
    return n + " B";
  }

  function fmtHex(n) {
    return "0x" + Number(n || 0).toString(16);
  }

  function blockColors(sec) {
    const ent = Number(sec.entropy || 0);
    if (sec.anomaly || ent >= 7.2) {
      return { base: "#c92a2a", light: "#ff6b6b", dark: "#7a1414" };
    }
    if (ent >= 6.5) {
      return { base: "#d9822b", light: "#ffc078", dark: "#8c4a0b" };
    }
    if (ent >= 4.0) {
      return { base: "#2c7bb6", light: "#74c0fc", dark: "#16466b" };
    }
    return { base: "#3b8c52", light: "#8ce99a", dark: "#1e522d" };
  }

  // Squarified-style strip treemap with WinDirStat cushion shading.
  function drawTreemap(sections) {
    const canvas = $("treemap");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(320, Math.floor(rect.width || 760));
    const h = 170;
    canvas.width = w;
    canvas.height = h;
    ctx.fillStyle = "#1a1a1a";
    ctx.fillRect(0, 0, w, h);
    treemapRects = [];

    const items = (sections || [])
      .map((s, idx) => ({ sec: s, idx, weight: Math.max(Number(s.raw_size || 0), Number(s.virtual_size || 0), 0) }))
      .filter((it) => it.weight > 0)
      .sort((a, b) => b.weight - a.weight);

    const total = items.reduce((acc, it) => acc + it.weight, 0);
    if (items.length === 0 || total === 0) {
      ctx.fillStyle = "#999999";
      ctx.font = "11px Consolas, monospace";
      ctx.fillText("No sized sections/streams to map.", 10, 20);
      return;
    }

    // Slice-and-dice alternating split by longer axis (simple, deterministic, fast).
    function layout(list, x, y, rw, rh, sum) {
      if (list.length === 0 || rw < 1 || rh < 1) return;
      if (list.length === 1) {
        const it = list[0];
        const col = blockColors(it.sec);
        const grad = ctx.createLinearGradient(x, y, x + rw, y + rh);
        grad.addColorStop(0, col.light);
        grad.addColorStop(0.28, col.base);
        grad.addColorStop(1, col.dark);
        ctx.fillStyle = grad;
        ctx.fillRect(x, y, rw, rh);
        ctx.strokeStyle = "#111111";
        ctx.lineWidth = 1;
        ctx.strokeRect(x + 0.5, y + 0.5, Math.max(0, rw - 1), Math.max(0, rh - 1));
        if (rw >= 44 && rh >= 18) {
          ctx.fillStyle = "#ffffff";
          ctx.font = "bold 10px Consolas, monospace";
          const label = String(it.sec.name || "(unnamed)");
          const maxChars = Math.max(2, Math.floor((rw - 8) / 6));
          const short = label.length > maxChars ? label.slice(0, maxChars - 1) + "~" : label;
          ctx.fillText(short, x + 4, y + 12);
        }
        treemapRects.push({ x, y, w: rw, h: rh, sec: it.sec, idx: it.idx, pct: (it.weight / total) * 100 });
        return;
      }

      // Split list into two balanced groups by weight.
      let acc = 0;
      let split = 1;
      for (let i = 0; i < list.length - 1; i++) {
        acc += list[i].weight;
        split = i + 1;
        if (acc >= sum / 2) break;
      }
      const left = list.slice(0, split);
      const right = list.slice(split);
      const frac = sum > 0 ? acc / sum : 0.5;
      if (rw >= rh) {
        const lw = Math.round(rw * frac);
        layout(left, x, y, lw, rh, acc);
        layout(right, x + lw, y, rw - lw, rh, sum - acc);
      } else {
        const lh = Math.round(rh * frac);
        layout(left, x, y, rw, lh, acc);
        layout(right, x, y + lh, rw, rh - lh, sum - acc);
      }
    }

    layout(items, 0, 0, w, h, total);
  }

  function hitTestTreemap(ev) {
    const canvas = $("treemap");
    const rect = canvas.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    for (const r of treemapRects) {
      if (mx >= r.x && mx <= r.x + r.w && my >= r.y && my <= r.y + r.h) {
        return r;
      }
    }
    return null;
  }

  const MAX_UPLOAD_BYTES = 256 * 1024 * 1024;

  async function scanFile(file) {
    hideError();
    if (file.size > MAX_UPLOAD_BYTES) {
      showError("File is " + fmtBytes(file.size) + " (web UI limit is 256 MB). Use CLI: dissect.exe scan <file>");
      $("status").textContent = "File too large";
      return;
    }
    $("status").textContent = "Scanning " + file.name + " (" + fmtBytes(file.size) + ")...";
    const fd = new FormData();
    fd.append("file", file, file.name);

    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        credentials: "same-origin",
        body: fd,
      });
      if (!resp.ok) {
        const text = await resp.text();
        throw new Error(text.trim() || "Scan failed (" + resp.status + ")");
      }
      const rep = await resp.json();
      currentReport = rep;
      renderReport(rep);
      $("status").textContent = rep.file + " | " + (rep.format || "UNKNOWN") + " | " + fmtBytes(rep.size) + " | " + (rep.format === "UNKNOWN" ? "UNSUPPORTED" : rep.verdict + " (" + rep.score + "/100)");
    } catch (err) {
      let msg = err.message || "Scan failed";
      if (msg === "Failed to fetch") {
        msg = "Could not reach local Dissect backend (it may have stopped, timed out, or rejected the upload). Check if dissect-app is running or use CLI: dissect.exe scan <file>.";
      }
      showError(msg);
      $("status").textContent = "Error";
    }
  }

  function renderReport(rep) {
    const isUnknown = rep.format === "UNKNOWN";
    const isBinary = rep.format === "PE" || rep.format === "ELF";
    const isPE = rep.format === "PE";
    $("empty-state").classList.add("hidden");
    $("report").classList.remove("hidden");
    $("ov-file").textContent = rep.file || "(unknown)";
    const hdr = rep.header || {};
    const parts = [hdr.subtype || rep.format, hdr.machine, hdr.subsystem, fmtBytes(rep.size || 0)].filter(Boolean);
    if (isUnknown && rep.magic) parts.push(rep.magic);
    $("ov-meta").textContent = parts.join(" | ");

    const badge = $("ov-verdict");
    if (isUnknown) {
      badge.className = "verdict-tag unknown";
      badge.textContent = "UNSUPPORTED";
      $("ov-score").textContent = "Not analyzed statically";
    } else {
      badge.className = "verdict-tag " + verdictClass(rep.verdict);
      badge.textContent = rep.verdict || "UNKNOWN";
      $("ov-score").textContent = "Score " + (rep.score || 0) + "/100";
    }

    const kv = $("ov-kv");
    clear(kv);
    const hashes = rep.hashes || {};
    const rows = [
      ["SHA-256", hashes.sha256],
      ["SHA-1", hashes.sha1],
      ["MD5", hashes.md5],
      ["Imphash", hashes.imphash],
      ["Rich Hash", hashes.rich_hash],
      ["Entropy", (Number(rep.file_entropy || 0)).toFixed(2) + " bits/byte"],
      ["Entry Point", hdr.entry_point_rva ? fmtHex(hdr.entry_point_rva) + (hdr.entry_point_section ? " (" + hdr.entry_point_section + ")" : "") : ""],
      ["Functions", rep.function_count ? rep.function_count + " disc." + (rep.pdata_count ? " / " + rep.pdata_count + " .pdata" : "") : ""],
      ["Runtime", Array.isArray(rep.runtimes) ? rep.runtimes.join(", ") : ""],
      ["Packers", Array.isArray(rep.packers) ? rep.packers.join(", ") : ""],
      ["Security Dir", isPE ? (hdr.has_security_dir ? (hdr.is_signed ? "verified" : "present (unverified)") : "none") : ""],
      ["Signer", hdr.signer_subject ? hdr.signer_subject + (hdr.is_signed ? "" : " (unverified)") + (hdr.signer_not_after ? ", exp " + hdr.signer_not_after : "") : ""],
      ["Issuer", hdr.signer_issuer || ""],
    ];
    for (const [k, v] of rows) {
      if (!v) continue;
      kv.appendChild(el("dt", null, k));
      kv.appendChild(el("dd", null, v));
    }

    // Strict SHA-256 hex check before constructing external hash-lookup URLs (zero uploads, zero keys).
    const links = [
      ["vt-link", "https://www.virustotal.com/gui/file/"],
      ["mb-link", "https://bazaar.abuse.ch/sample/"],
      ["ha-link", "https://www.hybrid-analysis.com/search?query="],
    ];
    const validSha = Boolean(hashes.sha256 && /^[0-9a-f]{64}$/i.test(hashes.sha256));
    for (const [id, prefix] of links) {
      const a = $(id);
      if (validSha) {
        a.setAttribute("href", prefix + hashes.sha256);
        a.classList.remove("hidden");
      } else {
        a.removeAttribute("href");
        a.classList.add("hidden");
      }
    }

    $("intel-box").classList.add("hidden");
    clear($("intel-box"));
    $("disasm-card").classList.toggle("hidden", !isBinary);
    $("hex-card").classList.remove("hidden");
    $("sections-card").classList.toggle("hidden", isUnknown);
    $("imports-card").classList.toggle("hidden", !isBinary);
    $("strings-card").classList.toggle("hidden", isUnknown);
    $("findings-card").classList.toggle("hidden", isUnknown);
    $("treemap").closest(".map-pane").classList.toggle("hidden", isUnknown);
    const decoded = rep.decoded_payloads || [];
    const children = rep.children || [];
    $("decoded-card").classList.toggle("hidden", decoded.length === 0);
    $("children-card").classList.toggle("hidden", children.length === 0);

    const secLabels = {
      OLE: "Streams",
      ZIP: "Archive Entries",
      PDF: "PDF Summary",
      LNK: "Shortcut Metadata",
      SCRIPT: "Script Stats",
    };
    $("sections-title").textContent = (secLabels[rep.format] || "Sections") + " (" + (rep.sections || []).length + ")";

    if (!isUnknown) {
      renderFindings(rep.findings || []);
      renderDecoded(decoded);
      renderChildren(children);
      renderSections(rep.sections || []);
      drawTreemap(rep.sections || []);
      if (isBinary) {
        renderDisasm(rep.entry_disasm || []);
        renderImports();
      }
      renderStrings();
    }
    loadHex(0);
  }

  async function loadHex(off) {
    const safeOff = Math.max(0, Number(off) || 0);
    hexOffset = safeOff;
    $("hex-offset").value = fmtHex(safeOff);
    try {
      const resp = await fetch("/api/hex?offset=" + encodeURIComponent(fmtHex(safeOff)) + "&len=" + HEX_PAGE, {
        credentials: "same-origin",
      });
      if (!resp.ok) return;
      const data = await resp.json();
      hexOffset = Number(data.offset || 0);
      hexTotal = Number(data.total || 0);
      $("hex-offset").value = fmtHex(hexOffset);
      $("hex-meta").textContent = fmtHex(hexOffset) + " - " + fmtHex(hexOffset + Number(data.length || 0)) + " / " + fmtHex(hexTotal);
      const body = $("hex-body");
      clear(body);
      for (const ln of (data.lines || [])) {
        const tr = el("tr");
        tr.appendChild(el("td", null, ln.offset || ""));
        tr.appendChild(el("td", null, ln.hex || ""));
        tr.appendChild(el("td", null, ln.ascii || ""));
        body.appendChild(tr);
      }
    } catch (_) {
      // Ignore transient hex fetch errors
    }
  }

  function renderDecoded(items) {
    $("decoded-count").textContent = String(items.length);
    const body = $("decoded-body");
    clear(body);
    for (const d of items) {
      const tr = el("tr");
      tr.appendChild(el("td", null, d.kind || ""));
      tr.appendChild(el("td", null, d.source || ""));
      tr.appendChild(el("td", null, d.decoded || ""));
      body.appendChild(tr);
    }
  }

  function renderChildren(items) {
    $("children-count").textContent = String(items.length);
    const body = $("children-body");
    clear(body);
    for (const c of items) {
      const tr = el("tr");
      tr.appendChild(el("td", null, c.path || ""));
      tr.appendChild(el("td", null, c.subtype || c.format || ""));
      tr.appendChild(el("td", null, c.verdict || ""));
      tr.appendChild(el("td", null, String(c.score || 0)));
      tr.appendChild(el("td", null, fmtBytes(c.size || 0)));
      tr.appendChild(el("td", null, Array.isArray(c.top_findings) ? c.top_findings.join("; ") : ""));
      body.appendChild(tr);
    }
  }

  function renderFindings(findings) {
    $("findings-count").textContent = String(findings.length);
    const list = $("findings-list");
    clear(list);
    if (findings.length === 0) {
      list.appendChild(el("div", { class: "finding muted" }, "No findings triggered."));
      return;
    }
    for (const f of findings) {
      const sev = String(f.severity || "info").toLowerCase();
      const box = el("div", { class: "finding sev-" + sev });
      const head = (f.attack ? "[" + f.attack + "] " : "") + (f.title || f.id);
      const meta = [f.evidence, f.section, f.offset].filter(Boolean).join(" | ");
      box.appendChild(el("div", null, head));
      if (meta) box.appendChild(el("div", { class: "finding-meta" }, meta));
      if (f.explanation) box.appendChild(el("div", { class: "finding-why" }, "Why: " + f.explanation));
      if (f.offset) {
        box.classList.add("clickable");
        box.addEventListener("click", () => {
          const parsed = parseInt(String(f.offset), 16);
          if (!Number.isNaN(parsed)) {
            loadHex(parsed);
            $("hex-card").scrollIntoView({ block: "nearest" });
          }
        });
      }
      list.appendChild(box);
    }
  }

  function renderSections(sections) {
    const body = $("sections-body");
    clear(body);
    sections.forEach((s, idx) => {
      const tr = el("tr", { "data-sec-idx": String(idx) });
      tr.appendChild(el("td", null, (s.contains_entry ? "* " : "") + (s.name || "")));
      tr.appendChild(el("td", null, s.permissions || ""));
      const entTd = el("td");
      const entVal = Number(s.entropy || 0);
      entTd.appendChild(el("progress", { max: "8", value: entVal.toFixed(2) }));
      entTd.appendChild(document.createTextNode(entVal.toFixed(2)));
      tr.appendChild(entTd);
      tr.appendChild(el("td", null, fmtHex(s.raw_size)));
      tr.appendChild(el("td", null, fmtHex(s.virtual_size)));
      tr.appendChild(el("td", { class: s.anomaly ? "anomaly" : "" }, s.anomaly || "ok"));
      if (s.raw_offset) {
        tr.classList.add("clickable");
        tr.addEventListener("click", () => {
          loadHex(Number(s.raw_offset));
          $("hex-card").scrollIntoView({ block: "nearest" });
        });
      }
      body.appendChild(tr);
    });
  }

  function renderDisasm(insns) {
    $("disasm-count").textContent = String(insns.length);
    const body = $("disasm-body");
    clear(body);
    for (const i of insns) {
      const tr = el("tr");
      tr.appendChild(el("td", null, fmtHex(i.va)));
      tr.appendChild(el("td", null, i.bytes || ""));
      tr.appendChild(el("td", null, i.text || ""));
      tr.appendChild(el("td", { class: "muted" }, i.annotation ? "; " + i.annotation : ""));
      body.appendChild(tr);
    }
  }

  function renderImports() {
    const body = $("imports-body");
    clear(body);
    const all = (currentReport && currentReport.imports) || [];
    const q = $("imports-filter").value.trim().toLowerCase();
    const filtered = q
      ? all.filter((i) => (i.library || "").toLowerCase().includes(q) || (i.name || "").toLowerCase().includes(q))
      : all;
    $("imports-count").textContent = filtered.length + "/" + all.length;
    for (const imp of filtered.slice(0, MAX_ROWS)) {
      const tr = el("tr");
      tr.appendChild(el("td", null, imp.library || ""));
      tr.appendChild(el("td", null, imp.name || ""));
      body.appendChild(tr);
    }
  }

  function renderStrings() {
    const body = $("strings-body");
    clear(body);
    const all = (currentReport && currentReport.strings) || [];
    const cat = $("strings-cat").value;
    const q = $("strings-filter").value.trim().toLowerCase();
    const filtered = all.filter((s) => {
      if (cat === "iocs" && !s.category) return false;
      if (cat !== "iocs" && cat !== "all" && s.category !== cat) return false;
      if (q && !(s.value || "").toLowerCase().includes(q)) return false;
      return true;
    });
    $("strings-count").textContent = filtered.length + "/" + all.length;
    for (const s of filtered.slice(0, MAX_ROWS)) {
      const tr = el("tr");
      tr.appendChild(el("td", null, fmtHex(s.offset)));
      tr.appendChild(el("td", null, s.category || s.encoding || ""));
      tr.appendChild(el("td", null, s.value || ""));
      body.appendChild(tr);
    }
  }

  async function loadHistory() {
    try {
      const resp = await fetch("/api/history", { credentials: "same-origin" });
      if (!resp.ok) throw new Error("Failed to load history (" + resp.status + ")");
      const data = await resp.json();
      const clusters = data.clusters || [];
      const entries = (data.entries || []).slice().reverse();

      const cList = $("clusters-list");
      clear(cList);
      if (clusters.length === 0) {
        cList.appendChild(el("div", { class: "muted" }, "No shared imphash or section hash clusters yet."));
      } else {
        for (const c of clusters) {
          const box = el("div", { class: "finding" });
          box.appendChild(el("div", null, c.kind + ": " + c.key + " (" + c.entries.length + " distinct samples)"));
          box.appendChild(el("div", { class: "finding-meta" }, c.entries.map((e) => e.file).join(", ")));
          cList.appendChild(box);
        }
      }

      const hBody = $("history-body");
      clear(hBody);
      for (const e of entries.slice(0, 200)) {
        const tr = el("tr");
        tr.appendChild(el("td", null, (e.timestamp || "").replace("T", " ").slice(0, 19)));
        tr.appendChild(el("td", null, e.verdict || ""));
        tr.appendChild(el("td", null, String(e.score || 0)));
        tr.appendChild(el("td", null, e.format || ""));
        tr.appendChild(el("td", null, e.file || ""));
        tr.appendChild(el("td", null, (e.sha256 || "").slice(0, 16) + "..."));
        hBody.appendChild(tr);
      }
    } catch (err) {
      showError(err.message);
    }
  }

  // Treemap hover & click-to-highlight
  $("treemap").addEventListener("mousemove", (ev) => {
    const hit = hitTestTreemap(ev);
    if (!hit) {
      $("map-hover").textContent = "Hover a block to inspect size and entropy; click to locate in table.";
      return;
    }
    const s = hit.sec;
    $("map-hover").textContent = (s.name || "(unnamed)") + "  |  " + fmtBytes(s.raw_size || s.virtual_size) + " (" + hit.pct.toFixed(1) + "%)  |  entropy " + Number(s.entropy || 0).toFixed(2) + (s.anomaly ? "  |  " + s.anomaly : "");
  });
  $("treemap").addEventListener("click", (ev) => {
    const hit = hitTestTreemap(ev);
    if (!hit) return;
    for (const r of document.querySelectorAll("#sections-body tr.selected")) {
      r.classList.remove("selected");
    }
    const row = document.querySelector('#sections-body tr[data-sec-idx="' + hit.idx + '"]');
    if (row) {
      row.classList.add("selected");
      row.scrollIntoView({ block: "nearest" });
    }
  });
  window.addEventListener("resize", () => {
    if (currentReport && currentReport.format !== "UNKNOWN") {
      drawTreemap(currentReport.sections || []);
    }
  });

  // Wire tabs
  for (const btn of document.querySelectorAll(".tab")) {
    btn.addEventListener("click", () => {
      for (const b of document.querySelectorAll(".tab")) b.classList.remove("active");
      btn.classList.add("active");
      const target = btn.getAttribute("data-tab");
      $("view-scan").classList.toggle("hidden", target !== "scan");
      $("view-history").classList.toggle("hidden", target !== "history");
      $("view-about").classList.toggle("hidden", target !== "about");
      if (target === "history") loadHistory();
      if (target === "scan" && currentReport && currentReport.format !== "UNKNOWN") {
        drawTreemap(currentReport.sections || []);
      }
    });
  }

  // Drag & drop across entire window
  const dz = $("dropzone");
  document.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag"); });
  document.addEventListener("dragleave", (e) => { if (!e.relatedTarget) dz.classList.remove("drag"); });
  document.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) scanFile(file);
  });
  $("file-input").addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) scanFile(file);
  });

  $("imports-filter").addEventListener("input", renderImports);
  $("strings-filter").addEventListener("input", renderStrings);
  $("strings-cat").addEventListener("change", renderStrings);

  $("hex-prev").addEventListener("click", () => loadHex(Math.max(0, hexOffset - HEX_PAGE)));
  $("hex-next").addEventListener("click", () => {
    if (hexOffset + HEX_PAGE < hexTotal) loadHex(hexOffset + HEX_PAGE);
  });
  $("hex-go").addEventListener("click", () => {
    const raw = $("hex-offset").value.trim();
    const val = raw.toLowerCase().startsWith("0x") ? parseInt(raw, 16) : parseInt(raw, 10);
    if (!Number.isNaN(val) && val >= 0) loadHex(val);
  });
  $("hex-offset").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("hex-go").click();
  });

  $("btn-export").addEventListener("click", () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "dissect-report.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  $("btn-wsb").addEventListener("click", () => {
    // Browsers do not reveal full local paths, so export a hardened offline template.
    // Use `dissect sandbox <file>` for auto-filled HostFolder path.
    const wsb = [
      "<Configuration>",
      "  <VGpu>Disable</VGpu>",
      "  <Networking>Disable</Networking>",
      "  <AudioInput>Disable</AudioInput>",
      "  <VideoInput>Disable</VideoInput>",
      "  <ProtectedClient>Enable</ProtectedClient>",
      "  <PrinterRedirection>Disable</PrinterRedirection>",
      "  <ClipboardRedirection>Disable</ClipboardRedirection>",
      "  <MappedFolders>",
      "    <MappedFolder>",
      "      <HostFolder>REPLACE_WITH_SAMPLE_FOLDER</HostFolder>",
      "      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\sample</SandboxFolder>",
      "      <ReadOnly>true</ReadOnly>",
      "    </MappedFolder>",
      "  </MappedFolders>",
      "  <LogonCommand>",
      "    <Command>explorer.exe C:\\Users\\WDAGUtilityAccount\\Desktop\\sample</Command>",
      "  </LogonCommand>",
      "</Configuration>",
      "",
    ].join("\r\n");
    const blob = new Blob([wsb], { type: "application/xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "dissect-sandbox-offline.wsb";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    $("status").textContent = "Downloaded offline .wsb template (replace HostFolder, or run: dissect sandbox <file>)";
  });

  $("btn-quit").addEventListener("click", async () => {
    try {
      await fetch("/api/quit", { method: "POST", credentials: "same-origin" });
    } catch (_) {
      // Backend closed connection as expected.
    }
    $("status").textContent = "Dissect stopped cleanly. You may close this window.";
    window.close();
  });

  $("btn-intel").addEventListener("click", async () => {
    const sha = currentReport && currentReport.hashes && currentReport.hashes.sha256;
    if (!sha) return;
    const box = $("intel-box");
    clear(box);
    box.classList.remove("hidden");
    box.textContent = "Checking hash only (file is not uploaded)...";
    try {
      const resp = await fetch("/api/intel", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sha256: sha }),
      });
      if (!resp.ok) throw new Error((await resp.text()).trim() || "Intel lookup failed");
      const data = await resp.json();
      clear(box);
      const parts = ["Intel (" + (data.cached ? "cached" : "live") + ", hash-only)"];
      if (data.virustotal) {
        const vt = data.virustotal;
        if (vt.unavailable || vt.error) parts.push("VT: " + vt.error);
        else if (!vt.found) parts.push("VT: not found");
        else parts.push("VT: " + vt.malicious + "/" + vt.total + " mal" + (vt.label ? " [" + vt.label + "]" : ""));
      }
      if (data.malware_bazaar) {
        const mb = data.malware_bazaar;
        if (mb.error) parts.push("MB: " + mb.error);
        else if (!mb.found) parts.push("MB: not found");
        else parts.push("MB: " + (mb.signature || "match"));
      }
      box.textContent = parts.join("  |  ");
    } catch (err) {
      clear(box);
      box.textContent = err.message || "Intel lookup failed";
    }
  });

  async function loadRecentPreview() {
    const body = $("recent-body");
    if (!body) return;
    try {
      const resp = await fetch("/api/history", { credentials: "same-origin" });
      if (!resp.ok) return;
      const data = await resp.json();
      const entries = (data.entries || []).slice().reverse().slice(0, 8);
      clear(body);
      if (entries.length === 0) {
        const tr = el("tr");
        const td = el("td", { colspan: "6", class: "muted" }, "No scans yet. Drop a file above to get started.");
        tr.appendChild(td);
        body.appendChild(tr);
        return;
      }
      for (const e of entries) {
        const tr = el("tr");
        tr.appendChild(el("td", null, (e.timestamp || "").replace("T", " ").slice(0, 19)));
        tr.appendChild(el("td", null, e.verdict || ""));
        tr.appendChild(el("td", null, String(e.score || 0)));
        tr.appendChild(el("td", null, e.format || ""));
        tr.appendChild(el("td", null, e.file || ""));
        tr.appendChild(el("td", null, (e.sha256 || "").slice(0, 16) + "..."));
        body.appendChild(tr);
      }
    } catch (_) {
      // Ignore if offline/closing
    }
  }

  async function loadInfo() {
    const elVer = $("about-version");
    if (!elVer) return;
    try {
      const resp = await fetch("/api/info", { credentials: "same-origin" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.version) {
        elVer.textContent = "Dissect " + data.version + " (static heuristic triage engine; local 127.0.0.1 only)";
      }
    } catch (_) {
      // Keep default label
    }
  }

  loadInfo();
  loadRecentPreview();
})();
