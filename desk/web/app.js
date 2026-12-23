/* Asset Desk — inventory-first ops console */
const $ = (id) => document.getElementById(id);
const PAGE_SIZE = 80;
const TOKEN_KEY = "step8_token";

function authToken() {
  try {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  } catch (_) {
    return "";
  }
}

const state = {
  runId: null,
  runs: [],
  baselines: [],
  inv: null,
  reachFilter: "",
  valueFilter: "",
  priorityOnly: false,
  showNoise: false,
  entityFilter: "",
  selectedKey: "",
  visibleLimit: PAGE_SIZE,
  logOffset: 0,
  poll: null,
  view: "assets",
  targets: [],
  schedule: null,
  loadingInv: false,
  searchTimer: 0,
  invSeq: 0,
  filterInv: null,
  filterReach: "",
  filterValue: "",
  filterPriority: false,
  filterNoise: false,
  filterEntity: "",
  filterQ: "",
  filterRows: null,
};

const TITLES = {
  assets: ["打新资产", "右上角选跑次。只展示相对上次基线的变化；完整库存见基线资产"],
  baseline: ["基线资产", "右上角按主体选择最近一次完整采集"],
  scans: ["扫描任务", "进度按收集阶段描述，不展示内部步骤编号"],
  new: ["添加目标", "一行一个主体；多家公司可分别入库，再用右上角下拉切换"],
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

const SOURCE_LABEL = {
  root: "备案 icpcli",
  icp: "备案 icpcli",
  subdomain: "子域名收集",
  crtsh: "crt.sh",
  hackertarget: "HackerTarget",
  otx: "AlienVault OTX",
  urljs: "历史链接与爬取",
  hist: "gau+cdx",
  crawl: "katana",
  js: "JS分析",
  jsluice: "jsluice",
  js_extract: "JS抽取",
  js_hosts: "JS隐藏域",
  plat: "协作平台",
  github: "GitHub",
  gitee: "Gitee",
  gitlab: "GitLab",
  gitcode: "GitCode",
  sourcegraph: "Sourcegraph",
  grepapp: "grep.app",
  postman: "Postman",
  swaggerhub: "SwaggerHub",
  apifox: "Apifox",
  apipost: "ApiPost",
  showdoc: "ShowDoc",
  eolink: "Eolink",
  stoplight: "Stoplight",
  readme: "ReadMe",
  docs: "公开文档",
  step45: "证书测绘",
  tlsx: "tlsx",
  uncover: "uncover",
  ip2host: "IP反查",
  host_pool: "主机池汇总",
  classify: "httpx探活",
};

const NOISE_LABEL = {
  catchall: "泛响应",
  soft_404: "软404",
  placeholder: "占位页",
  redirect_alias: "跳转别名",
  protocol_error: "协议错误",
  waf: "拦截页",
  evidence_only: "仅证据",
};

const BUCKET_LABEL = {
  unprobed: "未探测",
  no_http: "不可达",
  unknown_tech: "技术未识别",
  other: "其他站点",
  api: "API 接口",
  login: "登录入口",
  login_candidate: "疑似登录",
  admin_candidate: "疑似后台",
  admin: "后台管理",
  auth_wall: "需认证",
  cms: "CMS 站点",
  waf: "被拦截",
  catchall: "泛响应页",
};

async function api(path, opts) {
  const options = opts || {};
  const headers = new Headers(options.headers || {});
  const token = authToken();
  if (token && String(path).startsWith("/api/")) headers.set("X-Step8-Token", token);
  const res = await fetch(path, { ...options, headers });
  if (res.status === 401) {
    const box = $("authBox");
    if (box) box.open = true;
    const authMsg = $("authMsg");
    if (authMsg) authMsg.textContent = "Token 缺失或无效";
    const connHint = $("connHint");
    if (connHint) connHint.textContent = "需要 API Token";
  }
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

function bucketLabel(bucket) {
  return BUCKET_LABEL[bucket] || bucket || "—";
}

function oneSourceLabel(src) {
  const raw = String(src || "");
  if (!raw) return "";
  if (SOURCE_LABEL[raw]) return SOURCE_LABEL[raw];
  if (raw.startsWith("subfinder:")) return "subfinder:" + raw.slice(10);
  if (raw.startsWith("active:")) return "dnsx:" + raw.slice(7);
  return raw;
}

function sourceLabel(a) {
  if (a?.source_label) return a.source_label;
  const names = [];
  for (const src of a?.sources || []) {
    const label = oneSourceLabel(src);
    if (label && !names.includes(label)) names.push(label);
  }
  const primary = a?.source;
  if (primary) {
    const label = oneSourceLabel(primary);
    if (label && !names.includes(label)) names.push(label);
  }
  for (const src of a?.platform_sources || []) {
    const label = oneSourceLabel(src);
    if (label && !names.includes(label)) names.push(label);
  }
  return names.join(" · ") || "—";
}

function assetKey(a) {
  return a?.url || a?.host || "";
}

function currentRun() {
  return state.runs.find((r) => r.id === state.runId) || null;
}

function syncUrl() {
  const url = new URL(location.href);
  url.searchParams.set("view", state.view);
  if (state.runId) url.searchParams.set("run", state.runId);
  else url.searchParams.delete("run");
  history.replaceState(null, "", url);
}

function setInvStatus(text, kind) {
  const el = $("invStatus");
  if (!text) {
    el.hidden = true;
    el.textContent = "";
    el.className = "inv-status";
    return;
  }
  el.hidden = false;
  el.textContent = text;
  el.className = "inv-status" + (kind ? " " + kind : "");
}

function setView(name) {
  state.view = name;
  document.querySelectorAll(".rail-item").forEach((b) => {
    const on = b.dataset.view === name;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  const section = name === "baseline" ? "assets" : name;
  document.querySelectorAll(".view").forEach((v) => {
    const on = v.id === "view-" + section;
    v.classList.toggle("active", on);
    v.hidden = !on;
  });
  const [t, d] = TITLES[name] || ["", ""];
  $("pageTitle").textContent = t;
  $("pageDesc").textContent = d;
  syncUrl();
  if (name === "baseline" || name === "assets") renderRunSelect();
  if (name === "scans") startPollIfNeeded();
}

function isNoiseAsset(a) {
  return a?.kind === "web" && a?.display_eligible === false;
}

function scopeAssets() {
  let assets = state.inv?.assets || [];
  if (state.view === "assets") assets = assets.filter((a) => a.is_new);
  if (state.entityFilter) assets = assets.filter((a) => (a.entity || "") === state.entityFilter);
  return assets;
}

function filteredAssets() {
  const q = ($("q").value || "").trim().toLowerCase();
  if (
    state.filterRows &&
    state.filterInv === state.inv &&
    state.filterReach === state.reachFilter &&
    state.filterValue === state.valueFilter &&
    state.filterPriority === state.priorityOnly &&
    state.filterNoise === state.showNoise &&
    state.filterEntity === state.entityFilter &&
    state.filterQ === q
  ) {
    return state.filterRows;
  }
  const rows = scopeAssets().filter((a) => {
    if (state.reachFilter && (a.reach || "unprobed") !== state.reachFilter) return false;
    if (state.valueFilter && (a.value_level || "low") !== state.valueFilter) return false;
    if (state.priorityOnly && !a.priority) return false;
    if (!state.showNoise && isNoiseAsset(a)) return false;
    if (!q) return true;
    const blob = [a.host, a.url, a.title, a.bucket, a.quality_label, a.reach_label, a.value_label, a.source, a.source_label, a.entity, a.evidence_url, ...(a.tech || []), ...(a.sources || []), ...(a.platform_sources || [])]
      .join(" ")
      .toLowerCase();
    return blob.includes(q);
  });
  state.filterInv = state.inv;
  state.filterReach = state.reachFilter;
  state.filterValue = state.valueFilter;
  state.filterPriority = state.priorityOnly;
  state.filterNoise = state.showNoise;
  state.filterEntity = state.entityFilter;
  state.filterQ = q;
  state.filterRows = rows;
  return rows;
}

function invalidateFilter() {
  state.filterRows = null;
}

function kpiCard(k, v) {
  return `<div class="kpi"><span>${esc(k)}</span><b>${esc(v)}</b></div>`;
}

function renderKpis() {
  const c = state.inv?.counts || {};
  const ip = state.inv?.ip_summary || {};
  const inc = state.inv?.increment || {};
  const inp = state.inv?.input || {};
  const run = currentRun();
  const entities = inp.entities || [];
  const inputLabel = entities.length
    ? entities.join("、")
    : ((inp.roots_input || []).length ? (inp.roots_input || []).join("、") : (run?.title || ""));
  const ctx = $("contextLine");
  if (inputLabel || state.runId) {
    ctx.hidden = false;
    const pick = state.view === "baseline" ? "右上角按主体切换" : "右上角按跑次切换";
    ctx.textContent = [inputLabel, state.entityFilter, state.runId, pick].filter(Boolean).join(" · ");
  } else {
    ctx.hidden = true;
    ctx.textContent = "";
  }
  renderEntityChips();
  const incremental = state.view === "assets";
  const scope = scopeAssets();
  const countReach = (v) => scope.filter((a) => a.reach === v).length;
  const countValue = (v) => scope.filter((a) => a.value_level === v).length;
  const countPriority = () => scope.filter((a) => a.priority).length;
  const main = incremental
    ? [
        ["本次新增", c.new_assets ?? scope.length],
        ["新增可达", c.new_reachable ?? countReach("reachable")],
        ["新增不可达", countReach("unreachable")],
        ["新增高价值", c.new_high_value ?? countValue("high")],
        ["新增重点", c.new_priority ?? countPriority()],
        ["新增证书", c.new_certs ?? 0],
      ]
    : [
        ["全部资产", c.hosts_inventory ?? scope.length],
        ["重点资产", c.priority ?? countPriority()],
        ["可达", c.reachable ?? countReach("reachable")],
        ["不可达", c.unreachable ?? countReach("unreachable")],
        ["高价值", c.high_value ?? countValue("high")],
        ["中价值", c.medium_value ?? countValue("medium")],
      ];
  const more = incremental
    ? [
        ["新增主机", c.new_hosts ?? 0],
        ["新增 URL", c.new_urls ?? 0],
        ["新增端口", c.new_ports ?? 0],
        ["新增证书", c.new_certs ?? 0],
        ["主机池", c.host_pool ?? "—"],
        ["证书主机", c.cert_hosts ?? "—"],
        ["JS 隐藏域", c.js_hosts ?? "—"],
        ["JS 接口", c.js_api_urls ?? "—"],
        ["平台主机", c.hosts_plat ?? "—"],
        ["平台 URL", c.urls_plat ?? "—"],
        ["APP", c.apps ?? "—"],
        ["小程序", c.miniprograms ?? "—"],
        ["当前落点 IP", ip.ips_total ?? "—"],
        ["基线对比", inc.prev_run ? "已有基线" : "首次基线"],
      ]
    : [
        ["根域", c.roots ?? "—"],
        ["APP", c.apps ?? "—"],
        ["小程序", c.miniprograms ?? "—"],
        ["子域", c.subdomains ?? "—"],
        ["主机池", c.host_pool ?? "—"],
        ["证书主机", c.cert_hosts ?? "—"],
        ["主机端口", c.host_ports ?? "—"],
        ["JS 隐藏域", c.js_hosts ?? "—"],
        ["JS 接口", c.js_api_urls ?? "—"],
        ["平台主机", c.hosts_plat ?? "—"],
        ["平台 URL", c.urls_plat ?? "—"],
        ["普通资产", c.low_value ?? "—"],
        ["未探测", c.unprobed ?? "—"],
        ["当前落点 IP", ip.ips_total ?? "—"],
      ];
  $("kpiRow").innerHTML = main.map(([k, v]) => kpiCard(k, v)).join("");
  $("kpiMoreRow").innerHTML = more.map(([k, v]) => kpiCard(k, v)).join("");
}

function listHtml(items, emptyText) {
  return (items || []).map((x) => `<li>${esc(x)}</li>`).join("") || `<li>${esc(emptyText)}</li>`;
}

function currentEntities() {
  const fromInput = state.inv?.input?.entities || [];
  const fromAssets = [...new Set((state.inv?.assets || []).map((a) => a.entity).filter(Boolean))];
  const names = [...fromInput];
  for (const name of fromAssets) {
    if (!names.includes(name)) names.push(name);
  }
  return names;
}

function renderEntityChips() {
  const box = $("entityChips");
  if (!box) return;
  const names = currentEntities();
  if (names.length < 2) {
    box.hidden = true;
    box.innerHTML = "";
    if (state.entityFilter) {
      state.entityFilter = "";
      invalidateFilter();
    }
    return;
  }
  box.hidden = false;
  const chips = [
    `<button type="button" class="chip ${!state.entityFilter ? "on" : ""}" data-entity="" aria-pressed="${!state.entityFilter}">全部主体 · ${names.length}</button>`,
    ...names.map((name) => {
      const on = state.entityFilter === name;
      return `<button type="button" class="chip ${on ? "on" : ""}" data-entity="${esc(name)}" aria-pressed="${on}">${esc(name)}</button>`;
    }),
  ];
  box.innerHTML = chips.join("");
}

function icpLines(items, emptyText) {
  return (items || []).map((x) => `<li>${esc(x)}</li>`).join("") || `<li class="muted">${esc(emptyText)}</li>`;
}

function renderIcpProducts() {
  const panel = $("icpPanel");
  const body = $("icpBody");
  const hint = $("icpHint");
  if (!panel || !body) return;
  const products = state.inv?.icp_products || {};
  const entity = state.entityFilter;
  const scoped = entity && products.by_entity && products.by_entity[entity] ? products.by_entity[entity] : products;
  const apps = scoped.apps || [];
  const miniprograms = scoped.miniprograms || [];
  const quickapps = scoped.quickapps || [];
  const total = apps.length + miniprograms.length + quickapps.length;
  if (!state.inv || !total) {
    panel.hidden = true;
    body.innerHTML = "";
    return;
  }
  panel.hidden = false;
  if (hint) hint.textContent = `来源：${products.source_label || "备案 icpcli"}`;
  body.innerHTML = `<div class="inc-grid">
    <div class="inc-col"><h3>APP · ${esc(apps.length)}</h3><ul>${icpLines(apps, "本次备案未返回 APP")}</ul></div>
    <div class="inc-col"><h3>小程序 · ${esc(miniprograms.length)}</h3><ul>${icpLines(miniprograms, "本次备案未返回小程序")}</ul></div>
    <div class="inc-col"><h3>快应用 · ${esc(quickapps.length)}</h3><ul>${icpLines(quickapps, "本次备案未返回快应用")}</ul></div>
  </div>
  <p class="muted">这些名称来自第一次主体备案调研，以文字列在本区。</p>`;
}

function renderNoiseHelp() {
  const el = $("noiseBreak");
  if (!el) return;
  const counts = state.inv?.noise_counts || {};
  const labels = state.inv?.noise_labels || NOISE_LABEL;
  const parts = Object.keys(labels)
    .filter((k) => counts[k])
    .map((k) => `${labels[k] || NOISE_LABEL[k] || k} ${counts[k]}`);
  const hidden = state.inv?.counts?.hidden_noise;
  el.textContent = parts.length
    ? `本次隐藏 ${hidden ?? parts.length} 条：${parts.join(" · ")}`
    : (hidden ? `本次隐藏 ${hidden} 条噪声页` : "本次没有隐藏的噪声页");
}

function renderIncrement() {
  const panel = $("incrementPanel");
  const body = $("incrementBody");
  const inc = state.inv?.increment;
  if (state.view === "baseline" || !inc) {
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
  const addedCerts = (inc.cert_hosts?.added || []).slice(0, 12);
  const certLines = listHtml(addedCerts, "无新增证书名");
  if (!daxin.mode) {
    const addedHosts = (inc.hosts?.added || []).slice(0, 12);
    const addedPorts = (inc.host_ports?.added || []).slice(0, 12);
    const addedHostCount = inc.hosts?.added_count ?? addedHosts.length ?? 0;
    const addedCertCount = inc.cert_hosts?.added_count ?? addedCerts.length ?? 0;
    const addedLive = inc.display_added_count ?? inc.live_urls?.added_count ?? 0;
    body.innerHTML = `<div class="inc-grid">
      <div class="inc-col"><h3>新增主机名 +${esc(addedHostCount)}</h3><ul>${listHtml(addedHosts, "无新增主机名")}</ul></div>
      <div class="inc-col"><h3>新增证书名 +${esc(addedCertCount)}</h3><ul>${certLines}</ul></div>
      <div class="inc-col"><h3>新增主机端口</h3><ul>${listHtml(addedPorts, "无新增主机端口")}</ul></div>
    </div>
    <p class="muted">这次跑次还没有打新探测记录。可测新增 ${esc(addedLive)}。IP 只作为当前落点，不进入打新主列表。下一轮每日增量会先确认新主机状态码（含 40x），再分析 JS 与 sourcemap。</p>`;
    return;
  }
  const probes = daxin.probes || [];
  const probeLines = probes.slice(0, 16).map((p) => {
    const st = p.status == null ? (p.error || "无状态码") : String(p.status);
    return `<li>${esc(p.host)} · ${esc(st)}</li>`;
  }).join("") || "<li>无新增主机</li>";
  const apiLines = listHtml((daxin.js_api_urls || []).slice(0, 12), "无新增接口");
  const hostLines = listHtml((daxin.js_hosts || []).slice(0, 12), "无新增隐藏域");
  const queue = daxin.change_queue || {};
  const truncated = (daxin.new_hosts_truncated || []).length;
  const analyzed = (daxin.new_hosts_capped || []).length || probes.length;
  const queueSummary = [
    `新增 URL +${(queue.new_urls || []).length}`,
    `新增端口 +${(queue.new_host_ports || []).length}`,
    `新增证书 +${(queue.new_cert_hosts || []).length}`,
  ].join(" · ");
  body.innerHTML = `<div class="inc-grid">
    <div class="inc-col"><h3>新增主机名 +${esc(inc.hosts?.added_count ?? 0)} · 已分析 ${esc(analyzed)} / ${esc((daxin.new_hosts || []).length)} · 可达 ${esc(daxin.reachable ?? 0)}</h3><ul>${probeLines}</ul></div>
    <div class="inc-col"><h3>新增证书名 +${esc(inc.cert_hosts?.added_count ?? 0)}</h3><ul>${certLines}</ul></div>
    <div class="inc-col"><h3>JS 接口 +${esc((daxin.js_api_urls || []).length)} · map ${esc(daxin.maps_parsed || 0)}</h3><ul>${apiLines}${hostLines}</ul></div>
  </div>
  <p class="muted">待验分类：${esc(queueSummary)}${truncated ? ` · 超出配额未分析主机 ${esc(truncated)}` : ""}</p>`;
}

function renderChips() {
  const assets = state.inv?.assets || [];
  const scopeAll = state.view === "assets" ? assets.filter((a) => a.is_new) : assets;
  const scope = scopeAll.filter((a) => state.showNoise || !isNoiseAsset(a));
  const count = (fn) => scope.filter(fn).length;
  const noise = scopeAll.filter(isNoiseAsset).length;
  const noneOn = !state.reachFilter && !state.valueFilter && !state.priorityOnly && !state.showNoise;
  const chips = [
    `<button type="button" class="chip ${noneOn ? "on" : ""}" data-clear="1" aria-pressed="${noneOn}">全部 · ${scope.length}</button>`,
    `<button type="button" class="chip ${state.reachFilter === "reachable" ? "on" : ""}" data-reach="reachable" aria-pressed="${state.reachFilter === "reachable"}">可达 · ${count((a) => a.reach === "reachable")}</button>`,
    `<button type="button" class="chip ${state.reachFilter === "unreachable" ? "on" : ""}" data-reach="unreachable" aria-pressed="${state.reachFilter === "unreachable"}">不可达 · ${count((a) => a.reach === "unreachable")}</button>`,
    `<button type="button" class="chip ${state.reachFilter === "unprobed" ? "on" : ""}" data-reach="unprobed" aria-pressed="${state.reachFilter === "unprobed"}">未探测 · ${count((a) => a.reach === "unprobed")}</button>`,
    `<button type="button" class="chip ${state.valueFilter === "high" ? "on" : ""}" data-value="high" aria-pressed="${state.valueFilter === "high"}">高价值 · ${count((a) => a.value_level === "high")}</button>`,
    `<button type="button" class="chip ${state.valueFilter === "medium" ? "on" : ""}" data-value="medium" aria-pressed="${state.valueFilter === "medium"}">中价值 · ${count((a) => a.value_level === "medium")}</button>`,
    `<button type="button" class="chip ${state.valueFilter === "low" ? "on" : ""}" data-value="low" aria-pressed="${state.valueFilter === "low"}">普通 · ${count((a) => a.value_level === "low")}</button>`,
    `<button type="button" class="chip ${state.priorityOnly ? "on" : ""}" data-priority="1" aria-pressed="${state.priorityOnly}">只看重点 · ${count((a) => a.priority)}</button>`,
    `<button type="button" class="chip ${state.showNoise ? "on" : ""}" data-noise="1" aria-pressed="${state.showNoise}">含噪声页 · ${noise}</button>`,
  ];
  $("bucketChips").innerHTML = chips.join("");
}

function rowHtml(a, i) {
  const main = a.url || a.host || "—";
  const tech = (a.tech || []).slice(0, 3).join(", ") || "—";
  const st = a.status ?? "—";
  const bucket = a.bucket || "unprobed";
  const noise = isNoiseAsset(a) ? " noise" : "";
  const priority = a.priority ? " priority" : "";
  const selected = assetKey(a) === state.selectedKey;
  const reachClass = a.reach === "reachable" ? "ok" : (a.reach === "unreachable" ? "bad" : "dim");
  const newTypes = (a.new_types || []).join("/");
  const tags = [
    a.is_new ? `<span class="badge new">新增${newTypes ? "·" + esc(newTypes) : ""}</span>` : "",
    a.priority ? '<span class="badge priority">重点</span>' : "",
    `<span class="badge ${esc(bucket)}">${esc(bucketLabel(bucket))}</span>`,
    a.quality_label ? `<span class="badge quality">${esc(a.quality_label)}</span>` : "",
  ].filter(Boolean).join(" ");
  return `<tr class="${selected ? "sel" : ""}${noise}${priority}" data-i="${i}" tabindex="0" role="button" aria-selected="${selected}">
    <td class="host" title="${esc(a.url || main)}">${esc(main)}</td>
    <td><span class="reach ${reachClass}">${esc(a.reach_label || "未探测")}</span>${a.status != null ? ` <span class="http ${statusClass(a.status)}" title="HTTP ${esc(st)}">${esc(st)}</span>` : ""}</td>
    <td><span class="value ${esc(a.value_level || "low")}"><b>${esc(a.value_score ?? "—")}</b> ${esc(a.value_label || "")}</span></td>
    <td class="cell-clip source" title="${esc(sourceLabel(a))}">${esc(sourceLabel(a))}</td>
    <td class="tags">${tags}</td>
    <td class="cell-clip" title="${esc(a.title)}">${esc(a.title || "—")}<small class="tech">${esc(tech)}</small></td>
  </tr>`;
}

function renderTable() {
  const rows = filteredAssets();
  const body = $("assetRows");
  const scope = scopeAssets().filter((a) => state.showNoise || !isNoiseAsset(a));
  const all = scope.length;
  const countEl = $("tableCount");
  const moreBtn = $("btnMoreRows");
  if (countEl) {
    const reachable = scope.filter((a) => a.reach === "reachable").length;
    const highValue = scope.filter((a) => a.value_level === "high").length;
    countEl.hidden = !all;
    countEl.textContent = all
      ? `显示 ${rows.length} / ${all} 条 · 可达 ${reachable} · 高价值 ${highValue}`
      : "";
  }
  if (!rows.length) {
    const emptyText = state.loadingInv
      ? "正在读取库存…"
      : (all ? "无匹配资产" : (state.view === "assets" ? "本次没有新增资产；可切换到基线资产查看完整库存" : "无匹配资产"));
    body.innerHTML = `<tr><td colspan="6" class="empty">${emptyText}</td></tr>`;
    moreBtn.hidden = true;
    return;
  }
  const shown = rows.slice(0, state.visibleLimit);
  body.innerHTML = shown.map((a, i) => rowHtml(a, i)).join("");
  moreBtn.hidden = shown.length >= rows.length;
  moreBtn.textContent = `再显示 ${Math.min(PAGE_SIZE, rows.length - shown.length)} 行`;
}

function selectedAsset() {
  if (!state.selectedKey) return null;
  return filteredAssets().find((a) => assetKey(a) === state.selectedKey) || null;
}

function setDrawerOpen(open) {
  $("drawer").hidden = !open;
  $("assetSplit").classList.toggle("has-detail", open);
}

function renderDrawer(a) {
  const box = $("drawerBody");
  if (!a) {
    state.selectedKey = "";
    setDrawerOpen(false);
    box.classList.add("muted");
    box.innerHTML = "选中一行资产";
    return;
  }
  setDrawerOpen(true);
  box.classList.remove("muted");
  box.innerHTML = `
    <div class="kv">
      <b>主机</b><code>${esc(a.host)}</code>
      <b>地址</b><code>${esc(a.url || "—")}</code>
      <b>状态码</b><span class="http ${statusClass(a.status)}">${esc(a.status ?? "—")}</span>
      <b>可达性</b><span>${esc(a.reach_label || "未探测")}</span>
      <b>价值评分</b><span>${esc(a.value_score ?? "—")} · ${esc(a.value_label || "—")}</span>
      <b>新增类型</b><span>${a.is_new ? esc((a.new_types || []).join(" / ") || "新增") : "否"}</span>
      <b>分桶</b><span class="badge ${esc(a.bucket)}">${esc(bucketLabel(a.bucket || "unprobed"))}</span>
      <b>重点</b><span>${a.priority ? "是" : "否"}</span>
      <b>置信度</b><span>${esc(a.confidence || "—")}</span>
      <b>存活</b><span>${a.live ? "已确认" : "未确认"}</span>
      <b>质量</b><span>${esc(a.quality_label || a.quality_state || "—")}</span>
      <b>主表</b><span>${a.display_eligible === false ? "隐藏噪声" : "展示"}</span>
      <b>标题</b><span>${esc(a.title || "—")}</span>
      <b>服务</b><span>${esc(a.webserver || "—")}</span>
      <b>技术</b><span>${esc((a.tech || []).join(", ") || "—")}</span>
      <b>主体</b><span>${esc(a.entity || "—")}</span>
      <b>来源</b><span>${esc(sourceLabel(a))}</span>
      <b>质量原因</b><span>${esc(a.quality_reason || "—")}</span>
      <b>证据</b><span>${a.evidence_url ? `<a href="${esc(a.evidence_url)}" target="_blank" rel="noopener noreferrer">${esc(a.evidence_url)}</a>` : "—"}</span>
    </div>
    <pre class="raw">${esc(JSON.stringify(a, null, 2))}</pre>`;
}

function markSelectedRow() {
  $("assetRows").querySelectorAll("tr[data-i]").forEach((tr) => {
    const row = filteredAssets()[Number(tr.dataset.i)];
    const on = row && assetKey(row) === state.selectedKey;
    tr.classList.toggle("sel", !!on);
    tr.setAttribute("aria-selected", on ? "true" : "false");
  });
}

function pickRow(index) {
  const row = filteredAssets()[index];
  if (!row) return;
  state.selectedKey = assetKey(row);
  markSelectedRow();
  renderDrawer(row);
}

function renderRunSelect() {
  const sel = $("runSelect");
  if (state.view === "baseline") {
    if (!state.baselines.length) {
      sel.innerHTML = `<option value="">暂无基线主体</option>`;
      return;
    }
    sel.innerHTML = state.baselines
      .map((b) => {
        const mark = b.baseline_ready === false ? " · 基线未完成" : "";
        const disabled = b.run_id ? "" : " disabled";
        return `<option value="${esc(b.run_id)}" ${b.run_id === state.runId ? "selected" : ""}${disabled}>${esc((b.subject || "") + mark)}</option>`;
      })
      .join("");
    return;
  }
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
        <div class="meta run-id">${esc(r.id)}</div>
        <div class="meta"><span class="pill ${esc(r.status)}">${esc(statusText(r.status))}</span>${q} · ${esc(r.profile || "")}</div>
        <div class="progress-track slim"><div class="progress-bar" style="width:${pct}%"></div></div>
        <div class="meta">${esc(current)} · ${pct}%</div>
      </button>`;
    })
    .join("");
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
}

function renderInventory() {
  renderKpis();
  renderIcpProducts();
  renderNoiseHelp();
  renderIncrement();
  renderChips();
  renderTable();
  renderDrawer(selectedAsset());
}

async function refreshQueue() {
  try {
    const q = await api("/api/queue");
    const runningId = (q.running || [])[0] || "";
    const running = state.runs.find((r) => r.id === runningId);
    const label = running ? (running.title || running.id) : (runningId || "空闲");
    $("queueHint").textContent = `执行 ${label} · 排队 ${q.depth || 0}`;
  } catch (_) {
    $("queueHint").textContent = "队列未知";
  }
}

async function loadBaselines() {
  const data = await api("/api/baselines");
  state.baselines = data.subjects || [];
  renderRunSelect();
}

async function activateBaseline() {
  await loadBaselines();
  const current = state.baselines.find((b) => b.run_id === state.runId);
  const targetRun = current?.run_id || state.baselines[0]?.run_id || "";
  if (targetRun && targetRun !== state.runId) await selectRun(targetRun);
  else if (targetRun) await loadInventory();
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
  const seq = ++state.invSeq;
  if (!state.runId) {
    state.inv = null;
    invalidateFilter();
    setInvStatus("");
    renderKpis();
    renderIncrement();
    $("bucketChips").innerHTML = "";
    if ($("entityChips")) {
      $("entityChips").hidden = true;
      $("entityChips").innerHTML = "";
    }
    if ($("icpPanel")) $("icpPanel").hidden = true;
    $("assetRows").innerHTML = `<tr><td colspan="6" class="empty">选择跑次或添加目标</td></tr>`;
    $("btnMoreRows").hidden = true;
    renderDrawer(null);
    return;
  }
  state.loadingInv = true;
  setInvStatus("正在读取库存…");
  try {
    const inv = await api(`/api/runs/${state.runId}/inventory`);
    if (seq !== state.invSeq) return;
    state.inv = inv;
    invalidateFilter();
    state.selectedKey = "";
    state.visibleLimit = PAGE_SIZE;
    const baseline = state.view === "baseline" ? state.baselines.find((b) => b.run_id === state.runId) : null;
    if (baseline && baseline.baseline_ready === false) {
      setInvStatus("该主体已入库，最近一次收集尚未写成完整基线，当前展示这次跑次的库存。");
    } else {
      setInvStatus("");
    }
    state.loadingInv = false;
    renderInventory();
  } catch (err) {
    if (seq !== state.invSeq) return;
    state.inv = null;
    invalidateFilter();
    setInvStatus("库存读取失败：" + err.message + "。可点刷新重试。", "bad");
    $("assetRows").innerHTML = `<tr><td colspan="6" class="empty">库存读取失败</td></tr>`;
  } finally {
    if (seq === state.invSeq) state.loadingInv = false;
  }
}

function runIsActive(run) {
  return run && (run.status === "running" || run.status === "queued");
}

async function selectRun(id) {
  state.runId = id;
  state.logOffset = 0;
  state.reachFilter = "";
  state.valueFilter = "";
  state.priorityOnly = false;
  state.showNoise = false;
  state.entityFilter = "";
  state.visibleLimit = PAGE_SIZE;
  $("q").value = "";
  $("logBox").textContent = "";
  renderRunSelect();
  renderScanCards();
  syncUrl();
  await loadInventory();
  await refreshLogs();
  startPollIfNeeded();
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
      const wasPolling = !!state.poll;
      stopPoll();
      if (wasPolling) {
        await loadRuns();
        await loadInventory();
        await loadTargets();
      }
    }
  } catch (e) {
    console.warn(e);
  }
}

function startPollIfNeeded() {
  if (!runIsActive(currentRun())) {
    stopPoll();
    return;
  }
  startPoll();
}

function startPoll() {
  stopPoll();
  state.poll = setInterval(async () => {
    if (document.hidden) return;
    await refreshLogs();
    await loadRuns();
  }, 2000);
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
    split: !!$("splitTargets")?.checked,
  };
  $("btnStart").disabled = true;
  $("composeMsg").textContent = "提交中…";
  try {
    const data = await api("/api/targets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const n = (data.targets || []).length || 1;
    $("composeMsg").textContent = data.run?.message || (n > 1 ? `已入库 ${n} 个主体，可在右上角切换` : `已入库 ${data.target?.name || ""}`);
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
    $("schedMsg").textContent = `已入队 ${(data.queued || []).length} 条增量任务`;
    await loadRuns();
    setView("scans");
    if (data.queued?.[0]) await selectRun(data.queued[0]);
  } catch (err) {
    $("schedMsg").textContent = "失败: " + err.message;
  }
}

function resetTableWindow() {
  state.visibleLimit = PAGE_SIZE;
  state.selectedKey = "";
  renderTable();
  renderDrawer(null);
}

function bindEvents() {
  const tokenInput = $("apiToken");
  if (tokenInput) tokenInput.value = authToken();
  const authForm = $("authForm");
  if (authForm) {
    authForm.onsubmit = (ev) => {
      ev.preventDefault();
      const token = ($("apiToken")?.value || "").trim();
      try {
        if (token) sessionStorage.setItem(TOKEN_KEY, token);
        else sessionStorage.removeItem(TOKEN_KEY);
      } catch (_) {}
      const msg = $("authMsg");
      if (msg) msg.textContent = "已保存，正在刷新…";
      location.reload();
    };
  }
  document.querySelectorAll(".rail-item").forEach((b) => {
    b.onclick = () => {
      const name = b.dataset.view;
      setView(name);
      if (name === "baseline") {
        activateBaseline();
        return;
      }
      if (name === "assets" && state.inv) {
        invalidateFilter();
        renderInventory();
      }
    };
  });
  $("runSelect").onchange = () => {
    if ($("runSelect").value) selectRun($("runSelect").value);
  };
  $("btnRefresh").onclick = async () => {
    await loadRuns();
    if (state.view === "baseline") await loadBaselines();
    await loadInventory();
    await loadTargets();
    await refreshLogs();
    startPollIfNeeded();
  };
  $("q").oninput = () => {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(() => {
      invalidateFilter();
      resetTableWindow();
    }, 120);
  };
  $("btnMoreRows").onclick = () => {
    state.visibleLimit += PAGE_SIZE;
    renderTable();
    markSelectedRow();
  };
  $("btnCloseDrawer").onclick = () => {
    state.selectedKey = "";
    markSelectedRow();
    renderDrawer(null);
  };
  $("bucketChips").onclick = (ev) => {
    const btn = ev.target.closest(".chip");
    if (!btn) return;
    if (btn.dataset.clear) {
      state.reachFilter = "";
      state.valueFilter = "";
      state.priorityOnly = false;
      state.showNoise = false;
    } else if (btn.dataset.noise) state.showNoise = !state.showNoise;
    else if (btn.dataset.priority) state.priorityOnly = !state.priorityOnly;
    else if (btn.dataset.reach) state.reachFilter = state.reachFilter === btn.dataset.reach ? "" : btn.dataset.reach;
    else if (btn.dataset.value) state.valueFilter = state.valueFilter === btn.dataset.value ? "" : btn.dataset.value;
    invalidateFilter();
    renderChips();
    resetTableWindow();
  };
  $("entityChips").onclick = (ev) => {
    const btn = ev.target.closest(".chip");
    if (!btn) return;
    state.entityFilter = btn.dataset.entity || "";
    invalidateFilter();
    renderInventory();
    resetTableWindow();
  };
  $("assetRows").onclick = (ev) => {
    const tr = ev.target.closest("tr[data-i]");
    if (tr) pickRow(Number(tr.dataset.i));
  };
  $("assetRows").onkeydown = (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const tr = ev.target.closest("tr[data-i]");
    if (!tr) return;
    ev.preventDefault();
    pickRow(Number(tr.dataset.i));
  };
  $("scanGrid").onclick = (ev) => {
    const card = ev.target.closest(".scan-card");
    if (card?.dataset.id) selectRun(card.dataset.id);
  };
  $("targetList").onchange = async (ev) => {
    const el = ev.target.closest("[data-daily]");
    if (!el) return;
    await api(`/api/targets/${el.dataset.daily}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ daily: el.checked }),
    });
    await loadTargets();
  };
  $("targetList").onclick = async (ev) => {
    const el = ev.target.closest("[data-collect]");
    if (!el) return;
    const data = await api(`/api/targets/${el.dataset.collect}/collect`, { method: "POST" });
    await loadRuns();
    setView("scans");
    await selectRun(data.id);
  };
  $("composeForm").onsubmit = createScan;
  $("scheduleForm").onsubmit = saveSchedule;
  $("btnRunSched").onclick = runScheduleNow;
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.selectedKey) {
      state.selectedKey = "";
      markSelectedRow();
      renderDrawer(null);
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) startPollIfNeeded();
  });
}

function preferredRun() {
  const params = new URLSearchParams(location.search);
  const wanted = params.get("run");
  if (wanted && state.runs.some((r) => r.id === wanted)) return state.runs.find((r) => r.id === wanted);
  return (
    state.runs.find((r) => r.status === "running" || r.status === "queued") ||
    state.runs.find((r) => r.title && r.status !== "cancelled") ||
    state.runs.find((r) => (r.classified || 0) > 0 && r.profile !== "imported") ||
    state.runs.find((r) => r.status === "ok" || r.status === "degraded") ||
    state.runs[0]
  );
}

async function boot() {
  bindEvents();
  try {
    const health = await api("/api/health");
    const missing = Object.entries(health.tools || {})
      .filter(([, ok]) => !ok)
      .map(([k]) => k);
    $("connHint").textContent = missing.length ? `API 已连接 · 缺工具 ${missing.join(",")}` : "API 已连接";
  } catch {
    $("connHint").textContent = authToken() ? "API 认证失败或未连接" : "API 未连接";
  }

  await loadRuns();
  await loadTargets();
  const params = new URLSearchParams(location.search);
  const view = params.get("view");
  const preferred = preferredRun();
  if (preferred) {
    setView(["scans", "new", "baseline"].includes(view) ? view : "assets");
    if (view === "baseline") {
      await loadBaselines();
      const targetRun = state.baselines.find((b) => b.run_id === preferred.id)?.run_id
        || state.baselines[0]?.run_id
        || preferred.id;
      await selectRun(targetRun);
    } else {
      await selectRun(preferred.id);
    }
  } else {
    setView("new");
  }
}

boot();
