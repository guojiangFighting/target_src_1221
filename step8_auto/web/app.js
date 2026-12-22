/* Asset Desk — inventory-first ops console */
const $ = (id) => document.getElementById(id);

const state = {
  runId: null,
  runs: [],
  inv: null,
  bucket: "",
  showNoise: false,
  selected: -1,
  logOffset: 0,
  poll: null,
  view: "assets",
  targets: [],
  schedule: null,
};

const TITLES = {
  assets: ["资产库存", "默认只看可测站点，噪声页可手动展开"],
  scans: ["扫描任务", "进度按收集阶段描述，不展示内部步骤编号"],
  new: ["添加目标", "公司全称或根域即可开始尽量全的初步收集"],
};

const STATUS_LABEL = {
  queued: "排队中",
  running: "收集中",
  ok: "完成",
  degraded: "完成（部分源降级）",
  failed: "中断",
  cancelled: "已取消",
  unknown: "未知",
};

async function api(path, opts) {
  const res = await fetch(path, opts);
  if (!res.ok) {
    let msg = await res.text();
    try {
      const j = JSON.parse(msg);
      if (j.detail) msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
    } catch (_) {}
    throw new Error(msg || res.statusText);
  }
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) return res.json();
  return res;
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function statusClass(code) {
  const n = Number(code);
  if (!n) return "";
  if (n >= 200 && n < 300) return "s2";
  if (n >= 300 && n < 400) return "s3";
  if (n >= 400 && n < 500) return "s4";
  if (n >= 500) return "s5";
  return "";
}

function statusText(st) {
  return STATUS_LABEL[st] || st || "—";
}

function setView(name) {
  state.view = name;
  document.querySelectorAll(".rail-item").forEach((b) => {
    const on = b.dataset.view === name;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  document.querySelectorAll(".view").forEach((v) => {
    const on = v.id === "view-" + name;
    v.classList.toggle("active", on);
    v.hidden = !on;
  });
  const [t, d] = TITLES[name] || ["", ""];
  $("pageTitle").textContent = t;
  $("pageDesc").textContent = d;
}

function isNoiseAsset(a) {
  return a?.kind === "web" && a?.display_eligible === false;
}

function filteredAssets() {
  const assets = state.inv?.assets || [];
  const q = ($("q").value || "").trim().toLowerCase();
  return assets.filter((a) => {
    if (state.bucket && (a.bucket || "unprobed") !== state.bucket) return false;
    if (!state.bucket && !state.showNoise && isNoiseAsset(a)) return false;
    if (!q) return true;
    const blob = [a.host, a.url, a.title, a.bucket, a.quality_label, ...(a.tech || [])].join(" ").toLowerCase();
    return blob.includes(q);
  });
}

function renderKpis() {
  const c = state.inv?.counts || {};
  const ip = state.inv?.ip_summary || {};
  const inc = state.inv?.increment || {};
  const inp = state.inv?.input || {};
  const inputLabel = (inp.entities || []).length
    ? `主体 ${(inp.entities || []).join("、")}`
    : ((inp.roots_input || []).length ? `根域 ${(inp.roots_input || []).join("、")}` : "");
  const items = [
    ["输入", inputLabel || "—"],
    ["根域", c.roots ?? "—"],
    ["子域", c.subdomains ?? "—"],
    ["主机池", c.host_pool ?? "—"],
    ["证书主机", c.cert_hosts ?? c.hosts_45 ?? "—"],
    ["主机端口", c.host_ports ?? "—"],
    ["JS隐藏域", c.js_hosts ?? "—"],
    ["JS接口", c.js_api_urls ?? "—"],
    ["表内资产", c.hosts_inventory ?? (state.inv?.assets || []).length ?? "—"],
    ["已探测", c.probed ?? c.classified ?? "—"],
    ["确认存活", c.confirmed_live ?? c.live_urls ?? "—"],
    ["可测站点", c.display_eligible ?? "—"],
    ["隐藏噪声", c.hidden_noise ?? "—"],
    ["打新主机", inc.daxin?.new_hosts?.length ?? (inc.prev_run ? (inc.hosts?.added_count ?? "—") : "基线")],
    ["打新证书名", inc.prev_run ? (inc.cert_hosts?.added_count ?? "—") : "基线"],
    ["打新可达", inc.daxin?.reachable ?? "—"],
    ["当前落点IP", ip.ips_total ?? "—"],
  ];
  $("kpiRow").innerHTML = items
    .map(([k, v]) => `<div class="kpi"><span>${esc(k)}</span><b>${esc(v)}</b></div>`)
    .join("");
}

function renderIncrement() {
  const panel = $("incrementPanel");
  const body = $("incrementBody");
  const inc = state.inv?.increment;
  if (!inc) {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;
  const prev = inc.prev_run;
  $("incrementHint").textContent = prev ? `对比 ${prev}` : "首次收集 · 基线";
  if (!prev) {
    body.innerHTML = `<p class="muted">这是该目标的首次收集，只建立基线。下次每日增量才做打新：先确认新主机状态码，再分析 JS 与 sourcemap。</p>`;
    return;
  }
  const daxin = inc.daxin || {};
  if (daxin.mode === "baseline") {
    body.innerHTML = `<p class="muted">${esc(daxin.note || "首次收集只建立基线。下次每日增量才做打新。")}</p>`;
    return;
  }
  const addedHosts = (inc.hosts?.added || []).slice(0, 12);
  const addedCerts = (inc.cert_hosts?.added || []).slice(0, 12);
  const addedPorts = (inc.host_ports?.added || []).slice(0, 12);
  const hostLinesSnap = addedHosts.map((x) => `<li>${esc(x)}</li>`).join("") || "<li>无新增主机名</li>";
  const certLines = addedCerts.map((x) => `<li>${esc(x)}</li>`).join("") || "<li>无新增证书名</li>";
  const portLines = addedPorts.map((x) => `<li>${esc(x)}</li>`).join("") || "<li>无新增主机端口</li>";
  if (!daxin.mode) {
    const addedHostCount = inc.hosts?.added_count ?? addedHosts.length ?? 0;
    const addedCertCount = inc.cert_hosts?.added_count ?? addedCerts.length ?? 0;
    const addedLive = inc.display_added_count ?? inc.live_urls?.added_count ?? 0;
    body.innerHTML = `<div class="inc-grid">
      <div class="inc-col"><h3>新增主机名 +${esc(addedHostCount)}</h3><ul>${hostLinesSnap}</ul></div>
      <div class="inc-col"><h3>新增证书名 +${esc(addedCertCount)}</h3><ul>${certLines}</ul></div>
      <div class="inc-col"><h3>新增主机端口</h3><ul>${portLines}</ul></div>
    </div>
    <p class="muted">这次跑次还没有打新探测记录。可测新增 ${esc(addedLive)}。IP 只作为当前落点，不进入打新主列表。下一轮每日增量会先确认新主机状态码（含 40x），再分析 JS 与 sourcemap。</p>`;
    return;
  }
  const probes = daxin.probes || [];
  const probeLines = probes.slice(0, 16).map((p) => {
    const st = p.status == null ? (p.error || "无状态码") : String(p.status);
    return `<li>${esc(p.host)} · ${esc(st)}</li>`;
  }).join("") || "<li>无新增主机</li>";
  const apiLines = (daxin.js_api_urls || []).slice(0, 12).map((x) => `<li>${esc(x)}</li>`).join("") || "<li>无新增接口</li>";
  const hostLines = (daxin.js_hosts || []).slice(0, 12).map((x) => `<li>${esc(x)}</li>`).join("") || "<li>无新增隐藏域</li>";
  body.innerHTML = `<div class="inc-grid">
    <div class="inc-col"><h3>新增主机名 +${esc(inc.hosts?.added_count ?? 0)} · 可达 ${esc(daxin.reachable ?? 0)} / ${esc((daxin.new_hosts || []).length)}</h3><ul>${probeLines}</ul></div>
    <div class="inc-col"><h3>新增证书名 +${esc(inc.cert_hosts?.added_count ?? 0)}</h3><ul>${certLines}</ul></div>
    <div class="inc-col"><h3>JS 接口 +${esc((daxin.js_api_urls || []).length)} · map ${esc(daxin.maps_parsed || 0)}</h3><ul>${apiLines}${hostLines}</ul></div>
  </div>`;
}

function renderChips() {
  const buckets = state.inv?.buckets || {};
  const entries = Object.entries(buckets).sort((a, b) => {
    if (a[0] === "unprobed" || a[0] === "no_http") return 1;
    if (b[0] === "unprobed" || b[0] === "no_http") return -1;
    return b[1] - a[1];
  });
  const visible = (state.inv?.assets || []).filter((a) => state.showNoise || !isNoiseAsset(a)).length;
  const noise = state.inv?.counts?.hidden_noise || 0;
  const chips = [["", state.showNoise ? "全部" : "可测", visible]].concat(
    entries.map(([k, n]) => [k, k === "unprobed" ? "未探测" : k === "no_http" ? "无响应" : k, n]),
  );
  const noiseChip = `<button type="button" class="chip ${state.showNoise ? "on" : ""}" data-noise="1" aria-pressed="${state.showNoise}">含噪声 · ${noise}</button>`;
  $("bucketChips").innerHTML = chips
    .map(
      ([k, label, n]) =>
        `<button type="button" class="chip ${(!state.bucket && !state.showNoise && k === "") || state.bucket === k ? "on" : ""}" data-b="${esc(k)}" aria-pressed="${state.bucket === k}">${esc(label)} · ${n}</button>`,
    )
    .join("") + noiseChip;
  $("bucketChips").querySelectorAll(".chip").forEach((btn) => {
    btn.onclick = () => {
      if (btn.dataset.noise) {
        state.showNoise = !state.showNoise;
      } else {
        state.bucket = btn.dataset.b;
      }
      state.selected = -1;
      renderChips();
      renderTable();
      renderDrawer(null);
    };
  });
}

function renderTable() {
  const rows = filteredAssets();
  const body = $("assetRows");
  const all = (state.inv?.assets || []).length;
  const countEl = $("tableCount");
  if (countEl) {
    countEl.hidden = !all;
    countEl.textContent = all
      ? `表内 ${rows.length} / ${all} 行 · 可测 ${state.inv?.counts?.display_eligible ?? "—"} · 已探测 ${state.inv?.counts?.probed ?? "—"}`
      : "";
  }
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="5" class="empty">无匹配资产</td></tr>`;
    return;
  }
  body.innerHTML = rows
    .map((a, i) => {
      const main = a.url || a.host || "—";
      const tech = (a.tech || []).slice(0, 3).join(", ") || "—";
      const st = a.status ?? "—";
      const bucket = a.bucket || "unprobed";
      const bucketLabel = bucket === "unprobed" ? "未探测" : bucket === "no_http" ? "无响应" : bucket;
      const noise = isNoiseAsset(a) ? " noise" : "";
      return `<tr class="${i === state.selected ? "sel" : ""}${noise}" data-i="${i}" tabindex="0" role="button" aria-selected="${i === state.selected}">
        <td class="host" title="${esc(a.url || main)}">${esc(main)}</td>
        <td><span class="http ${statusClass(a.status)}" title="HTTP ${esc(st)}">${esc(st)}</span></td>
        <td><span class="badge ${esc(bucket)}">${esc(bucketLabel)}</span> <span class="badge quality">${esc(a.quality_label || a.quality_state || "—")}</span></td>
        <td class="cell-clip" title="${esc(a.title)}">${esc(a.title || "—")}</td>
        <td class="cell-clip" title="${esc(tech)}">${esc(tech)}</td>
      </tr>`;
    })
    .join("");

  const pick = (i) => {
    state.selected = i;
    renderTable();
    renderDrawer(rows[i]);
  };

  body.querySelectorAll("tr[data-i]").forEach((tr) => {
    const i = Number(tr.dataset.i);
    tr.onclick = () => pick(i);
    tr.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        pick(i);
      }
    };
  });
}

function renderDrawer(a) {
  const box = $("drawerBody");
  if (!a) {
    box.classList.add("muted");
    box.innerHTML = `选中一行资产`;
    return;
  }
  box.classList.remove("muted");
  box.innerHTML = `
    <div class="kv">
      <b>Host</b><code>${esc(a.host)}</code>
      <b>URL</b><code>${esc(a.url || "—")}</code>
      <b>Status</b><span class="http ${statusClass(a.status)}">${esc(a.status ?? "—")}</span>
      <b>Bucket</b><span class="badge ${esc(a.bucket)}">${esc(a.bucket || "—")}</span>
      <b>Confidence</b><span>${esc(a.confidence || "—")}</span>
      <b>Live</b><span>${a.live ? "confirmed" : "no"}</span>
      <b>质量</b><span>${esc(a.quality_label || a.quality_state || "—")}</span>
      <b>主表</b><span>${a.display_eligible === false ? "隐藏噪声" : "展示"}</span>
      <b>Title</b><span>${esc(a.title || "—")}</span>
      <b>Server</b><span>${esc(a.webserver || "—")}</span>
      <b>Tech</b><span>${esc((a.tech || []).join(", ") || "—")}</span>
    </div>
    <pre class="raw">${esc(JSON.stringify(a, null, 2))}</pre>`;
}

function renderRunSelect() {
  const sel = $("runSelect");
  const runs = state.runs;
  if (!runs.length) {
    sel.innerHTML = `<option value="">无跑次</option>`;
    return;
  }
  sel.innerHTML = runs
    .map((r) => {
      const mark = r.status === "running" || r.status === "queued" ? ` [${statusText(r.status)}]` : "";
      const name = r.title ? `${r.title} · ` : "";
      return `<option value="${esc(r.id)}" ${r.id === state.runId ? "selected" : ""}>${esc(name + r.id)}${mark}</option>`;
    })
    .join("");
}

function renderProgress(prog) {
  const p = prog || {};
  $("progressCurrent").textContent = p.current || "选择任务查看进度";
  $("progressBar").style.width = `${Math.max(0, Math.min(100, Number(p.percent) || 0))}%`;
  const stages = p.stages || [];
  $("stageList").innerHTML = stages
    .map((s) => {
      const st = s.status || "pending";
      const label =
        st === "running" ? "进行中" : st === "pending" ? "等待" : st === "skipped" ? "本档跳过" : st === "failed" ? "未完成" : "已完成";
      return `<li class="${esc(st)}"><span>${esc(s.label)}</span><em>${esc(label)}</em></li>`;
    })
    .join("");
}

function renderScanCards() {
  const grid = $("scanGrid");
  if (!state.runs.length) {
    grid.innerHTML = `<div class="empty">还没有扫描任务</div>`;
    return;
  }
  grid.innerHTML = state.runs
    .map((r) => {
      const on = r.id === state.runId ? "on" : "";
      const q = r.status === "queued" && r.queue_position ? ` · #${r.queue_position}` : "";
      const prog = r.progress || {};
      const pct = Math.max(0, Math.min(100, Number(prog.percent) || 0));
      const current = prog.current || statusText(r.status);
      return `<button type="button" class="scan-card ${on}" data-id="${esc(r.id)}" aria-pressed="${r.id === state.runId}">
        <div class="id">${esc(r.title || r.id)}</div>
        <div class="meta"><span class="pill ${esc(r.status)}">${esc(statusText(r.status))}</span>${q} · ${esc(r.profile || "")}</div>
        <div class="progress-track slim"><div class="progress-bar" style="width:${pct}%"></div></div>
        <div class="meta">${esc(current)} · ${pct}%</div>
      </button>`;
    })
    .join("");
  grid.querySelectorAll(".scan-card").forEach((card) => {
    card.onclick = () => selectRun(card.dataset.id);
  });
}

function renderTargets() {
  const box = $("targetList");
  if (!state.targets.length) {
    box.innerHTML = `<p class="muted">还没有入库目标。添加后会出现在这里。</p>`;
    return;
  }
  box.innerHTML = state.targets
    .map((t) => {
      const inc = t.last_increment || {};
      const incText =
        inc.hosts_added == null
          ? "尚无基线对比"
          : `上次新增主机名 ${inc.hosts_added} · 证书名 ${inc.cert_hosts_added ?? 0} · 可测 ${inc.live_added ?? 0}`;
      return `<div class="target-row">
        <div>
          <b>${esc(t.name)}</b>
          <div class="meta">${esc((t.roots || []).join(", ") || (t.entities || []).join(", "))} · ${esc(incText)}</div>
        </div>
        <label class="check"><input type="checkbox" data-daily="${esc(t.id)}" ${t.daily ? "checked" : ""} /> 每日增量</label>
        <button type="button" class="btn" data-collect="${esc(t.id)}">再收集</button>
      </div>`;
    })
    .join("");
  box.querySelectorAll("[data-daily]").forEach((el) => {
    el.onchange = async () => {
      await api(`/api/targets/${el.dataset.daily}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ daily: el.checked }),
      });
      await loadTargets();
    };
  });
  box.querySelectorAll("[data-collect]").forEach((el) => {
    el.onclick = async () => {
      const data = await api(`/api/targets/${el.dataset.collect}/collect`, { method: "POST" });
      await loadRuns();
      setView("scans");
      await selectRun(data.id);
    };
  });
}

async function refreshQueue() {
  try {
    const q = await api("/api/queue");
    const running = (q.running || [])[0] || "空闲";
    $("queueHint").textContent = `执行 ${running} · 排队 ${q.depth || 0}`;
  } catch (_) {
    $("queueHint").textContent = "队列未知";
  }
}

async function loadRuns() {
  state.runs = await api("/api/runs");
  renderRunSelect();
  renderScanCards();
  await refreshQueue();
}

async function loadTargets() {
  const data = await api("/api/targets");
  state.targets = data.targets || [];
  state.schedule = data.schedule || {};
  $("schedEnabled").checked = !!state.schedule.enabled;
  $("schedTime").value = state.schedule.time || "00:00";
  $("schedTz").value = state.schedule.timezone || "Asia/Shanghai";
  renderTargets();
}

async function loadInventory() {
  if (!state.runId) {
    state.inv = null;
    renderKpis();
    renderIncrement();
    $("bucketChips").innerHTML = "";
    $("assetRows").innerHTML = `<tr><td colspan="5" class="empty">选择跑次或添加目标</td></tr>`;
    return;
  }
  state.inv = await api(`/api/runs/${state.runId}/inventory`);
  state.selected = -1;
  renderKpis();
  renderIncrement();
  renderChips();
  renderTable();
  renderDrawer(null);
}

async function selectRun(id) {
  state.runId = id;
  state.logOffset = 0;
  $("logBox").textContent = "";
  renderRunSelect();
  renderScanCards();
  startPoll();
  await loadInventory();
  await refreshLogs();
}

async function refreshLogs() {
  if (!state.runId) return;
  try {
    const run = await api(`/api/runs/${state.runId}`);
    $("scanStatus").textContent = statusText(run.status);
    $("scanStatus").className = "pill " + (run.status || "");
    renderProgress(run.progress);
    const logs = await api(`/api/runs/${state.runId}/logs?offset=${state.logOffset}`);
    if (logs.lines?.length) {
      $("logBox").textContent += ($("logBox").textContent ? "\n" : "") + logs.lines.join("\n");
      state.logOffset = logs.total;
      $("logBox").scrollTop = $("logBox").scrollHeight;
    }
    if (["ok", "degraded", "failed", "cancelled"].includes(run.status)) {
      stopPoll();
      await loadRuns();
      await loadInventory();
      await loadTargets();
    }
  } catch (e) {
    console.warn(e);
  }
}

function startPoll() {
  stopPoll();
  refreshLogs();
  state.poll = setInterval(async () => {
    await refreshLogs();
    await loadRuns();
  }, 1600);
}
function stopPoll() {
  if (state.poll) clearInterval(state.poll);
  state.poll = null;
}

async function createScan(ev) {
  ev.preventDefault();
  const body = {
    query: $("query").value,
    profile: $("profile").value || "deep",
    daily: $("daily").checked,
    start: true,
    force: $("force").checked,
  };
  $("btnStart").disabled = true;
  $("composeMsg").textContent = "提交中…";
  try {
    const data = await api("/api/targets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    $("composeMsg").textContent = data.run?.message || `已入库 ${data.target?.name || ""}`;
    await loadRuns();
    await loadTargets();
    setView("scans");
    if (data.run?.id) await selectRun(data.run.id);
  } catch (err) {
    $("composeMsg").textContent = "失败: " + err.message;
  } finally {
    $("btnStart").disabled = false;
  }
}

async function saveSchedule(ev) {
  ev.preventDefault();
  $("schedMsg").textContent = "保存中…";
  try {
    const data = await api("/api/schedule", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: $("schedEnabled").checked,
        time: $("schedTime").value || "00:00",
        timezone: $("schedTz").value.trim() || "Asia/Shanghai",
        profile: "deep",
      }),
    });
    $("schedMsg").textContent = `已保存：${data.enabled ? "启用" : "关闭"} · ${data.time} · ${data.timezone}`;
  } catch (err) {
    $("schedMsg").textContent = "失败: " + err.message;
  }
}

async function runScheduleNow() {
  $("schedMsg").textContent = "正在加入增量任务…";
  try {
    const data = await api("/api/schedule/run", { method: "POST" });
    $("schedMsg").textContent = `已入队 ${ (data.queued || []).length } 条增量任务`;
    await loadRuns();
    setView("scans");
    if (data.queued?.[0]) await selectRun(data.queued[0]);
  } catch (err) {
    $("schedMsg").textContent = "失败: " + err.message;
  }
}

async function boot() {
  try {
    const health = await api("/api/health");
    const missing = Object.entries(health.tools || {})
      .filter(([, ok]) => !ok)
      .map(([k]) => k);
    $("connHint").textContent = missing.length ? `API 已连接 · 缺工具 ${missing.join(",")}` : "API 已连接";
  } catch {
    $("connHint").textContent = "API 未连接";
  }

  document.querySelectorAll(".rail-item").forEach((b) => {
    b.onclick = () => setView(b.dataset.view);
  });
  $("runSelect").onchange = () => {
    if ($("runSelect").value) selectRun($("runSelect").value);
  };
  $("btnRefresh").onclick = async () => {
    await loadRuns();
    await loadInventory();
    await loadTargets();
    await refreshLogs();
  };
  $("q").oninput = () => {
    state.selected = -1;
    renderTable();
  };
  $("btnCloseDrawer").onclick = () => {
    state.selected = -1;
    renderTable();
    renderDrawer(null);
  };
  $("composeForm").onsubmit = createScan;
  $("scheduleForm").onsubmit = saveSchedule;
  $("btnRunSched").onclick = runScheduleNow;
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.selected >= 0) {
      state.selected = -1;
      renderTable();
      renderDrawer(null);
    }
  });

  await loadRuns();
  await loadTargets();
  const preferred =
    state.runs.find((r) => r.status === "running" || r.status === "queued") ||
    state.runs.find((r) => r.title && r.status !== "cancelled") ||
    state.runs.find((r) => (r.classified || 0) > 0 && r.profile !== "imported") ||
    state.runs.find((r) => r.status === "ok" || r.status === "degraded") ||
    state.runs[0];
  if (preferred) {
    setView("assets");
    await selectRun(preferred.id);
  } else {
    setView("new");
  }
}

boot();
