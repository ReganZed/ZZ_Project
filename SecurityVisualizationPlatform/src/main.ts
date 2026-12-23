import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  createElement,
  ShieldCheck,
  LayoutDashboard,
  Radio,
  BrainCircuit,
  Newspaper,
  Bookmark,
  Database,
  Settings,
  Search,
  RefreshCw,
  Sun,
  Moon,
  ChevronRight,
  ArrowUpRight,
  Clock3,
  ShieldAlert,
  Activity,
  Layers,
  Check,
  SlidersHorizontal,
  X,
  Inbox,
  ArrowLeft,
  Bell,
  ChartNoAxesCombined,
  CloudOff,
  ArrowRight,
  PanelLeft,
  LoaderCircle,
} from "lucide";
import type { Config, Detail, View, Source } from "./types";
import "./style.css";
const icons = {
  ShieldCheck,
  LayoutDashboard,
  Radio,
  BrainCircuit,
  Newspaper,
  Bookmark,
  Database,
  Settings,
  Search,
  RefreshCw,
  Sun,
  Moon,
  ChevronRight,
  ArrowUpRight,
  Clock3,
  ShieldAlert,
  Activity,
  Layers,
  Check,
  SlidersHorizontal,
  X,
  Inbox,
  ArrowLeft,
  Bell,
  ChartNoAxesCombined,
  CloudOff,
  ArrowRight,
  PanelLeft,
  LoaderCircle,
};
const icon = (k: keyof typeof icons) =>
  createElement(icons[k], {
    width: 18,
    height: 18,
    "stroke-width": 1.65,
    "aria-hidden": "true",
  }).outerHTML;
const h = (s: unknown) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ]!,
  );
const pages = [
  ["情报概览", "LayoutDashboard"],
  ["实时情报", "Radio"],
  ["AI 安全专区", "BrainCircuit"],
  ["每日简报", "Newspaper"],
  ["收藏与历史", "Bookmark"],
  ["来源状态", "Database"],
  ["设置", "Settings"],
] as const;
const topics = [
    "AI 与手机安全",
    "系统安全",
    "硬件与底层",
    "用户侧威胁",
    "研究与防御",
  ],
  levels = ["一般", "关注", "高风险", "紧急"];
const blank = () => ({
  text: "",
  platform: "",
  topic: -1,
  severity: 0,
  src: "",
  mode: "",
  sort: "latest",
  offset: 0,
  after: 0,
  before: 0,
  evidence: "",
  day_filter: 0,
  brief: 0,
});
let view: View,
  filter = blank(),
  page = 0,
  more = false,
  days = 7,
  chosen = 0,
  seq = 0,
  small = false,
  cur: Detail | undefined;
const $ = <T extends HTMLElement = HTMLElement>(s: string) =>
  document.querySelector<T>(s)!;
const time = (n: number, full = false) =>
  n
    ? new Date((n + 28800) * 1000)
        .toISOString()
        .slice(full ? 0 : 5, 16)
        .replace("T", " ")
    : "—";
const ymd = (d: number) => new Date(d * 86400000).toISOString().slice(0, 10);
const src = (id: string) => view.sources.find((s) => s.id === id)?.name ?? id;
const level = (n: number) => `<span class="risk l${n}">${levels[n]}</span>`;
const ctrl = (
  action: string,
  name: keyof typeof icons,
  label: string,
  extra = "",
) =>
  `<button class="ico ${extra}" data-do="${action}" title="${h(label)}" aria-label="${h(label)}">${icon(name)}</button>`;
const empty = (txt: string) =>
  `<div class="empty">${icon("Inbox")}<b>${h(txt)}</b></div>`;
const options = (a: (string | number)[][], v: string | number) =>
  a
    .map(
      ([k, t]) =>
        `<option value="${h(k)}" ${String(v) === String(k) ? "selected" : ""}>${h(t)}</option>`,
    )
    .join("");
const nameBtn = (u: string, text: string) =>
  `<button class="external" data-do="link" data-url="${h(u)}">${h(text)} ${icon("ArrowUpRight")}</button>`;
function status(s: Source) {
  if (!s.enabled) return "已停用";
  if (view.pending.includes(s.id)) return "同步中";
  if (s.err) return "异常";
  if (!s.ok) return "等待采集";
  if (s.note && s.id !== "nvd") return "需核查";
  if (s.next + 120 < view.time) return "延迟";
  return s.id === "nvd" && s.note ? "待补充" : "正常";
}
const problems = () =>
  view.sources.filter((s) => ["异常", "需核查", "延迟"].includes(status(s)))
    .length;
let snackTimer = 0;
function snack(msg: unknown) {
  const out = $("#snack");
  (drawer.open ? drawer : document.body).append(out);
  out.textContent = String(msg);
  out.hidden = false;
  clearTimeout(snackTimer);
  snackTimer = window.setTimeout(() => (out.hidden = true), 4300);
}
$("#app").innerHTML =
  `<aside></aside><main><header></header><div id="scroll"><div id="body"></div></div></main><dialog id="drawer"></dialog><div role="status" id="snack" hidden></div>`;
const drawer = $<HTMLDialogElement>("#drawer");
function remember() {
  try {
    localStorage.setItem(
      "brief.ui",
      JSON.stringify({
        page,
        filter,
        days,
        small,
        more,
        chosen,
        y: $("#scroll").scrollTop,
      }),
    );
  } catch {}
}
let restore = 0;
try {
  const a = JSON.parse(localStorage.getItem("brief.ui") || "null");
  if (a && pages[a.page as number]) {
    page = a.page;
    filter = { ...blank(), ...a.filter };
    days = a.days || 7;
    small = !!a.small;
    more = !!a.more;
    chosen = a.chosen || 0;
    restore = a.y || 0;
  }
} catch {}
function frame() {
  document.documentElement.dataset.theme = view.config.light ? "light" : "dark";
  $("#app").className = small ? "collapsed" : "";
  const total = view.sources.filter((s) => s.enabled).length,
    ok = view.sources.filter((s) => status(s) === "正常").length,
    alerts = problems();
  $("aside").innerHTML =
    `<div class="brand">${icon("ShieldCheck")}<div>手机安全情报<small>Mobile Security Brief</small></div></div>
 <nav>${pages.map(([label, k], i) => `${i === 5 ? "<hr>" : ""}<button data-do="page:${i}" title="${label}" class="${page === i ? "active" : ""}">${icon(k)}<span>${label}</span>${i === 4 && view.stats.stars ? `<small>${view.stats.stars}</small>` : ""}</button>`).join("")}</nav>
 <div class="sidefoot"><button data-do="page:5" title="查看来源"><i class="dot ${alerts ? "warn" : ""}"></i><span>${ok} / ${total} 来源正常</span></button><small>本地数据库　·　v0.1.0</small></div>`;
  const last = Math.max(...view.sources.map((x) => x.attempt));
  $("header").innerHTML =
    `${ctrl("collapse", "PanelLeft", "收起或展开侧栏")}<strong>${pages[page][0]}</strong>
 <span class="grow"></span><button id="quick" data-do="search">${icon("Search")}搜索情报 <kbd>Ctrl K</kbd></button>
 <button class="quiet stamp" data-do="page:5">${view.running ? "正在检查来源" : last ? "上次检查 " + time(last).slice(6) : "等待首次检查"}</button>
 ${ctrl("refresh", view.running ? "LoaderCircle" : "RefreshCw", "立即检查", view.running ? "spin" : "")}
 ${ctrl("theme", view.config.light ? "Moon" : "Sun", "切换明暗主题")}
 ${ctrl("notifications", "Bell", "应用内消息")}`;
}
function stats() {
  const v = view.stats;
  return `<div class="kpis">${(
    [
      ["今日新增与更新", v.today, "Activity", "today"],
      ["高风险及以上", v.major, "ShieldAlert", "major"],
      ["AI 相关线索", v.ai, "BrainCircuit", "ai"],
      ["已收录事件", v.total, "Layers", "all"],
    ] as const
  )
    .map(
      ([name, n, k, m]) =>
        `<button data-do="metric:${m}" class="${m}"><span>${icon(k)}${name}</span><b>${n}</b>${icon("ChevronRight")}</button>`,
    )
    .join("")}</div>`;
}
function chart() {
  const start = view.day - days + 1;
  const series = Array.from({ length: days }, (_, j) => {
    const d = start + j;
    const n = view.trend.filter((t) => t.d === d).reduce((a, t) => a + t.n, 0);
    return { d, n, known: n > 0 || view.coverage.some((c) => c.day === d) };
  });
  const max = Math.max(1, ...series.map((t) => t.n));
  const platforms = ["Android", "iOS", "HarmonyOS", "移动端", "华为手机"]
    .map((p) => ({
      p,
      n: view.trend
        .filter((t) => t.d >= start && t.platform.includes(p))
        .reduce((a, t) => a + t.n, 0),
    }))
    .filter((t) => t.n || ["Android", "iOS", "HarmonyOS"].includes(t.p))
    .sort((a, b) => b.n - a.n);
  return `<div class="box chart"><div class="boxTitle">${icon("ChartNoAxesCombined")}发布趋势<span class="grow"></span></div>
 <div class="range">${[7, 30, 90].map((v) => `<button data-do="range:${v}" class="${v === days ? "on" : ""}">${v} 天</button>`).join("")}</div>
 <div class="bars">${series.map((t) => `<button data-do="day:${t.d}" ${!t.known ? "disabled" : ""} title="${ymd(t.d)}　${t.known ? t.n + " 项" : "无采集记录"}"><i style="height:${t.known ? Math.max((t.n / max) * 85, 2) : 0}%">${days === 7 && t.known ? `<b>${t.n}</b>` : ""}</i></button>`).join("")}</div>
 <div class="axis"><span>${ymd(start).slice(5)}</span><span>${ymd(view.day).slice(5)}</span></div>
 <small>按原始发布日期统计，空白表示缺少记录。</small>
 <hr><div class="boxTitle">系统分布</div>
 ${platforms.map(({ p, n }) => `<button class="platform" data-do="platform:${p}">${p === "移动端" ? "移动端未细分" : p}<span>${n}</span><i><b style="width:${(100 * n) / Math.max(1, platforms[0].n)}%"></b></i></button>`).join("")}<small>多平台事件分别计入相关系统。</small></div>`;
}
function digest() {
  const recent = view.briefs[0],
    current = recent && recent.day === view.day;
  return `<div class="digest"><div class="boxTitle">${icon("Newspaper")}${current ? "今日简报" : "过去 24 小时"}<span class="grow"></span><button class="quiet" data-do="page:3">简报记录 ${icon("ChevronRight")}</button></div>
 ${
   current
     ? `<button class="digestLink" data-do="page:3">09:00　共 ${recent.report.total} 项动态，其中紧急 ${recent.report.urgent} 项。${recent.report.gaps.length ? "部分来源待补采。" : ""}</button>`
     : view.focus.length
       ? view.focus
           .slice(0, 2)
           .map(
             (f) =>
               `<button class="digestLink" data-do="detail:${f.id}"><span>${h(src(f.src))}</span><b>${h(f.title)}</b></button>`,
           )
           .join("")
       : `<p>${view.running ? "正在检查公开来源…" : "已同步来源中，近 24 小时暂无新增事件。"}</p>`
 }
 <small>每天 09:00（北京时间）生成简报。关闭窗口后托盘继续运行。</small></div>`;
}
function controls() {
  const v = filter;
  const select = (
    name: keyof typeof filter,
    label: string,
    a: (string | number)[][],
  ) =>
    `<select aria-label="${label}" data-filter="${name}">${options(a, v[name])}</select>`;
  return `<div class="filters"><label class="search">${icon("Search")}<input type="search" id="keyword" placeholder="标题、厂商、CVE…" value="${h(v.text)}"></label>
 ${select("platform", "平台", [["", "全部系统"], ...["Android", "iOS", "HarmonyOS", "华为手机", "移动端"].map((s) => [s, s])])}
 ${select("severity", "风险", [
   [0, "全部风险"],
   [1, "关注及以上"],
   [2, "高风险及以上"],
   [3, "仅紧急"],
 ])}
 ${ctrl("more", "SlidersHorizontal", "更多筛选", more ? "selected" : "")}
 <button class="quiet" data-do="clear">重置</button>
 ${
   more
     ? `<div class="advanced">${page !== 2 ? select("topic", "主题", [[-1, "全部主题"], ...topics.map((s, i) => [i, s])]) : ""}
 ${select("src", "来源", [["", "所有来源"], ...view.sources.map((s) => [s.id, s.name])])}
 ${select("evidence", "证据", [["", "全部证据"], ...["研究原文", "厂商公告", "官方目录", "厂商发布", "单一报道", "预印本", "目录与厂商印证"].map((s) => [s, s])])}
 ${select("sort", "排序", [
   ["latest", "最近更新"],
   ["severity", "风险优先"],
   ["topic", "主题优先"],
   ["published", "原文时间"],
 ])}
 ${
   page !== 2
     ? select("mode", "阅读状态", [
         ["", "全部记录"],
         ["star", "仅收藏"],
         ["unseen", "仅未读"],
         ["today", "今日更新"],
       ])
     : ""
 }
 <label>从<input aria-label="开始日期" data-date="after" type="date" value="${v.after ? ymd((v.after + 28800) / 86400) : ""}"></label>
 <label>至<input aria-label="截止日期" data-date="before" type="date" value="${v.before ? ymd((v.before + 28800) / 86400 - 1) : ""}"></label></div>`
     : ""
 }
 </div>`;
}
function feed() {
  const { events, total } = view;
  const title = filter.brief
    ? ymd(filter.brief) + " · 简报事件"
    : filter.day_filter
      ? ymd(filter.day_filter) + " · 原文发布"
      : filter.mode === "today"
        ? "今日更新"
        : filter.mode === "star"
          ? "已收藏"
          : page === 2
            ? "AI 相关动态"
            : "情报流";
  return `<div class="box feed"><div class="boxTitle">${title}<small>${total} 项</small><span class="grow"></span><button hidden id="changes" data-do="repaint">有更新 · 点击查看</button></div>
 ${
   page === 2
     ? `<div class="tabs">${[
         ["", "全部"],
         ["verified", "角色有依据"],
         ["pending", "待核实"],
       ]
         .map(
           ([k, v]) =>
             `<button class="${filter.mode === k ? "on" : ""}" data-do="role:${k}">${v}</button>`,
         )
         .join("")}</div>`
     : ""
 }
 ${controls()}
 ${
   events
     .map(
       (
         e,
       ) => `<div class="entry ${e.seen ? "seen" : ""}"><button data-do="detail:${e.id}" class="entryMain"><div>${level(e.severity)}<span class="system">${h(e.platform)}</span><small>${h(src(e.src))}　·　${h(e.evidence)}</small><time>${time(e.changed)}</time></div>
 <h3>${h(e.zh || e.title)}</h3><div class="subrow"><span>P${e.topic}　${topics[e.topic]}</span>${e.codes ? `<span>${e.codes} 个 CVE</span>` : ""}${e.reports > 1 ? `<span>${e.reports} 篇报道</span>` : ""}${e.role ? `<span>${h(e.role)}</span>` : ""}${e.version > 1 ? "<span>已修订</span>" : ""}</div></button>
 ${ctrl("star:" + e.id, "Bookmark", e.star ? "取消收藏" : "收藏", e.star ? "filled" : "")}</div>`,
     )
     .join("") ||
   empty(
     view.running
       ? "正在采集公开资料…"
       : page === 2
         ? "当前筛选下暂无 AI 相关线索"
         : "当前筛选下没有记录",
   )
 }
 ${total > 50 ? `<div class="pager"><button data-do="back" ${!filter.offset ? "disabled" : ""}>上一页</button>${filter.offset / 50 + 1} / ${Math.ceil(total / 50)}<button data-do="next" ${filter.offset + 50 >= total ? "disabled" : ""}>下一页</button></div>` : ""}</div>`;
}

function sources() {
  return `<div class="heading"><h2>来源健康度</h2><span class="grow"></span><button class="primary" data-do="refresh">${icon("RefreshCw")}检查全部</button></div>
 <p class="muted">成功时间表示已取到有效响应。条目时间来自原始发布方，条目数为上次解析的相关事件或补充记录。重复检查有冷却时间。</p>
 <div class="box sourceList">${view.sources
   .map(
     (s) => `<div class="source">
 <div><b>${nameBtn(s.url, s.name)}</b><small>${s.group}　·　每 ${s.minutes} 分钟</small></div>
 <div class="state ${s.err ? "bad" : ""}">${status(s)}<small>相关 ${s.count} 条</small></div>
 <div>${time(s.ok)}<small>上次成功</small></div><div>${time(s.latest)}<small>最新条目</small></div><div>${s.enabled ? time(s.next) : "—"}<small>下次检查</small></div>
 <div class="row">${s.enabled ? ctrl("refresh:" + s.id, "RefreshCw", "检查此来源") : ""}<button class="quiet" data-do="toggle:${s.id}">${s.enabled ? "停用" : "启用"}</button></div>
 ${s.err || s.note ? `<small class="sourceNote">${h(s.err || s.note)}</small>` : ""}</div>`,
   )
   .join("")}</div>
 <p class="muted">NVD 只补充已收录编号的公开元数据。This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>`;
}
function briefs() {
  const r = view.briefs.find((b) => b.day === chosen) || view.briefs[0];
  if (!r)
    return `<h2>每日简报</h2><div class="box first"><h3>${icon("Clock3")} 下一份简报　${ymd(view.day + (view.time >= view.day * 86400 + 3600 ? 1 : 0))} 09:00</h3>
 <p>首次运行不会伪造过去的简报。程序在托盘运行时，按北京时间每天九点生成一份。关机或睡眠期间错过的简报将在恢复后补发。</p>${digest()}</div>`;
  const t = r.report;
  return `<div class="heading"><h2>每日简报</h2><span class="grow"></span><select id="briefPick" aria-label="简报日期">${options(
    view.briefs.map((b) => [b.day, ymd(b.day)]),
    r.day,
  )}</select></div>
 <div class="box brief"><small>${time(r.cutoff - 86400, true)} — ${time(r.cutoff, true)}　·　北京时间</small>
 <h2>${t.total} 项动态　·　${t.urgent} 项紧急</h2>
 <p>${t.ai ? "有 " + t.ai + " 项有一手依据的 AI 进展。" : "本期未发现有明确依据的 AI 新进展。"}</p>
 ${t.gaps.length ? `<p class="warning">仅覆盖已同步来源。待复核　${h(t.gaps.map((g) => src(g.id)).join("、"))}</p>` : ""}
 ${t.items.map((e, i) => `<button class="reportRow" data-do="detail:${e.id}"><small>0${i + 1}　${h(src(e.src))} · ${h(e.change)}</small><h3>${h(e.title)}</h3>${h(e.action)}</button>`).join("")}
 <div class="heading"><small>生成于 ${time(r.created, true)} ${t.late ? "· 已修订" : ""}</small><span class="grow"></span><button data-do="brief:${r.day}">查看全部 ${icon("ArrowRight")}</button></div></div>`;
}
function settings() {
  const c = view.config;
  const check = (k: keyof Config, title: string) =>
    `<label class="check"><input type="checkbox" name="${k}" ${c[k] ? "checked" : ""}>${title}</label>`;
  const field = (k: keyof Config, title: string, type = "text") =>
    `<label>${title}<input name="${k}" type="${type}" value="${h(c[k])}" ${type === "number" ? 'min="0" step="any"' : ""} autocomplete="off"></label>`;
  return `<form id="prefs">
 <div class="heading"><h2>设置</h2><span class="grow"></span><button type="button" class="quiet" data-do="testNotice">发送测试通知</button><button class="primary" type="submit">保存设置</button></div>
 <div class="box group"><h3>采集与通知</h3><div class="checks">
 ${check("notify", "每日 09:00 系统通知")}${check("alerts", "重大事件立即通知")}${check("autostart", "登录时启动到托盘")}
 <label>新闻检查间隔　<select name="interval">${options(
   [15, 30, 60].map((n) => [n, n + " 分钟"]),
   c.interval,
 )}</select></label></div>
 <p>关闭主窗口后会留在托盘。右键托盘图标可以退出并停止采集。通知由 Windows 控制，未显示时可查看应用内消息。</p></div>
 <div class="box group"><h3>AI 服务　<small>${view.hasKey ? "已保存系统凭据" : "尚未配置 · 本地模式"}</small></h3>
 <p>支持 OpenAI 兼容的 Chat Completions 接口。密钥由 Windows 凭据管理器保存，更换地址将清除旧绑定。未启用 AI 时保留原文和本地分类。</p>
 <div class="fields">${field("endpoint", "Base URL", "url")}<label>API Key<input type="password" autocomplete="new-password" name="key" placeholder="${view.hasKey ? "留空保留已保存的密钥" : "仅保存到当前系统用户"}"></label>
 ${field("model", "模型名称")}${field("deep_model", "深度分析模型（留空沿用基础模型）")}</div>
 <div class="row"><button type="button" class="outline" data-do="testAI">测试已保存的配置</button>
 ${view.hasKey ? '<button type="button" class="quiet" data-do="forget">删除密钥</button>' : ""}<small>测试会发送一段固定短文本，可能计费。</small></div>
 ${view.aiStatus ? `<p>${h(view.aiStatus)}</p>` : ""}
 <hr>${check("auto_ai", "自动解读新事件")}<p>仅对勾选的来源发送标题和必要短摘录。请确认来源许可及服务商的数据处理方式，手动解读同样遵循下列选择。</p>
 <div class="checks">${view.sources
   .filter((s) => s.id !== "nvd")
   .map(
     (s) =>
       `<label class="check"><input name="share" type="checkbox" value="${s.id}" ${c.share.includes(s.id) ? "checked" : ""}>${h(s.name)}</label>`,
   )
   .join("")}</div></div>
 <div class="box group"><h3>请求与费用</h3><p>自动请求到达上限后暂停。单价按每百万 Token 填写，币种保持一致。0 表示未设定金额。请以服务商账单为准。</p>
 <div class="fields">${field("cap", "自动请求上限 / 日", "number")}${field("deep_cap", "其中深度请求上限", "number")}${field("in_price", "输入单价", "number")}${field("out_price", "输出单价", "number")}${field("budget", "每日金额上限", "number")}${field("monthly", "月度预警值", "number")}</div>
 <p>今日请求 ${view.usage.calls} 次　·　含深度 ${view.usage.deep} 次　·　${c.in_price && c.out_price ? "今日估算 " + view.usage.cost.toFixed(4) + "，本月 " + view.month.toFixed(4) : "尚无单价，无法估算金额"} ${c.monthly && view.month >= c.monthly ? " · 本月已达到预警值" : ""}</p>
 <button type="submit" class="primary">保存设置</button></div>
 <div class="box group"><h3>本地数据</h3><p>公开事件默认保留 180 天，简报保留 365 天。已收藏事件不自动删除。数据库存放在 %LOCALAPPDATA%\\com.mobilebrief.desktop，密钥与内容分开保存。</p><div class="row"><button type="button" class="outline" data-do="clearAI">清理解读缓存</button><button type="button" class="outline" data-do="clearRead">清空已读状态</button><button type="button" class="quiet" data-do="quit">退出并停止采集</button></div></div>
 </form>`;
}
function paint(reset = false) {
  const y = $("#scroll").scrollTop;
  frame();
  const note = problems()
    ? `<button class="warning" data-do="page:5">${icon("CloudOff")} ${problems()} 个来源需要检查，当前仅展示已同步信息。查看来源 ${icon("ChevronRight")}</button>`
    : "";
  $("#body").innerHTML =
    page === 0
      ? `<div class="heading"><h2>安全动态</h2><span class="grow"></span><small>${ymd(view.day)}　·　北京时间</small></div>${note}${stats()}<div class="home"><div>${digest()}${feed()}</div>${chart()}</div>`
      : page === 5
        ? sources()
        : page === 6
          ? settings()
          : page === 3
            ? briefs()
            : `<h2>${pages[page][0]}</h2>${note}${page === 2 ? '<p class="muted">区分 AI 辅助发现、受控演示和现实攻击。关键词命中只作为线索，不能证明系统已被攻破。</p>' : ""}${feed()}`;
  $("#scroll").scrollTop = reset ? 0 : y;
  if (restore) {
    $("#scroll").scrollTop = restore;
    restore = 0;
  }
  remember();
}
async function load(reset = false) {
  const n = ++seq;
  const v = await invoke<View>("snapshot", { filter });
  if (n !== seq) return;
  view = v;
  paint(reset);
}
async function go(i: number, p: Partial<typeof filter> = {}) {
  page = i;
  filter = { ...blank(), ...p };
  more = false;
  if (i === 2) filter.topic = 0;
  if (i === 4) {
    filter.mode = "star";
    more = true;
  }
  await load(true);
}
async function show(id: number) {
  if (drawer.querySelector("#snack")) document.body.append($("#snack"));
  const d = (cur = await invoke<Detail>("detail", { id })),
    i = d.item;
  const ai = d.ai;
  drawer.innerHTML = `<div class="drawerTop">${ctrl("close", "ArrowLeft", "关闭详情")}事件详情<span class="grow"></span>${ctrl("star:" + d.id, "Bookmark", d.star ? "已收藏" : "收藏", d.star ? "filled" : "")}${ctrl("close", "X", "关闭")}</div>
 <article><div class="row">${level(i.severity)}<b>${h(i.platform)}</b> P${i.topic} · ${topics[i.topic]}</div><h2>${h(ai?.headline_zh || i.title)}</h2>
 <small>${h(src(d.src))}　·　${time(i.published, true)} 发布　·　${i.evidence}</small>
 <p>${h(i.summary) || "来源未提供摘要，建议核对原文。"}</p>
 ${nameBtn(i.url, "打开原文")}<h3>判断依据</h3><p>${h(i.reason)} ${h(i.role)}</p><p>${h(i.action)}</p>
 <h3>AI 中文解读</h3>
 ${
   ai
     ? `${ai.claims.map((c) => `<p>${h(c.text)} <small>${h(c.evidence_ids.join(" · "))}</small></p>`).join("")}<p>AI 推断　${h(ai.assessment_zh)}</p><p>建议　${h(ai.action_zh)}</p>${ai.conflicts.length ? `<p>分歧　${h(ai.conflicts.join("、"))}</p>` : ""}`
     : view.hasKey
       ? `<button class="outline" data-do="analyze:${d.id}">${icon("BrainCircuit")} 解读此事件（可能计费）</button>`
       : '<button class="quiet" data-do="page:6">配置自己的 API Key 后可用　→</button>'
 }
 <h3>报道与引用</h3>${d.reports.map((r, n) => `<div class="reportRow"><small>S${n + 1}　${h(src(r.src))}　·　${time(r.published, true)}</small>${nameBtn(r.url, r.title)}</div>`).join("")}
 ${d.codes.length ? `<details><summary>涉及 ${d.codes.length} 个 CVE · 查看公开记录</summary>${d.codes.map((c) => `<div class="codeRow">${nameBtn("https://nvd.nist.gov/vuln/detail/" + c.cve, c.cve)} <small>${c.exploited ? "KEV 收录　" : ""}${h(c.score || "待补充")}</small></div>`).join("")}</details>` : ""}
 ${d.related.length ? `<h3>关联事件</h3>${d.related.map((e) => `<button class="reportRow" data-do="detail:${e.id}"><small>${h(e.cve || "相同平台与主题")}</small>${h(e.title)}</button>`).join("")}` : ""}
 <h3>版本记录</h3>${d.history.map((v) => `<details><summary>v${v.v}　${h(v.change)}　${time(v.stamp, true)}</summary><p>${h(v.snapshot.summary)}</p></details>`).join("")}
 <small>首次入库　${time(d.first, true)}</small></article>`;
  if (!drawer.open) drawer.showModal();
  drawer.scrollTop = 0;
}

async function save() {
  const f = new FormData($<HTMLFormElement>("#prefs")),
    cfg = { ...view.config } as Config;
  for (const key of Object.keys(cfg) as (keyof Config)[]) {
    if (key === "light") continue;
    const v = cfg[key],
      s = f.get(key);
    Object.assign(cfg, {
      [key]:
        key === "share"
          ? f.getAll(key)
          : typeof v === "boolean"
            ? !!s
            : typeof v === "number"
              ? Number(s)
              : String(s || "").trim(),
    });
  }
  if (
    cfg.endpoint !== view.config.endpoint &&
    view.hasKey &&
    !confirm("更换服务地址后旧密钥将被删除，自动解读将关闭。确认继续？")
  )
    return;
  const field = $<HTMLInputElement>("[name=key]"),
    key = field.value;
  field.value = "";
  await invoke("update_config", { cfg, key, remove: false });
  await load();
  snack("设置已保存");
}
async function action(el: HTMLElement) {
  const [act, arg] = el.dataset.do!.split(":"),
    id = Number(arg);
  switch (act) {
    case "collapse":
      small = !small;
      frame();
      remember();
      break;
    case "page":
      if (drawer.open) drawer.close();
      await go(id);
      break;
    case "theme":
      view.config.light = !view.config.light;
      await invoke("update_config", {
        cfg: view.config,
        key: "",
        remove: false,
      });
      frame();
      break;
    case "refresh":
      await invoke("refresh", { id: arg || "" });
      snack("已请求检查，冷却中的来源会自动跳过");
      break;
    case "link":
      await invoke("open_source", { url: el.dataset.url });
      break;
    case "more":
      more = !more;
      paint();
      break;
    case "search":
      await go(1);
      $("#keyword").focus();
      break;
    case "metric":
      await go(
        arg === "ai" ? 2 : 1,
        arg === "major"
          ? { severity: 2 }
          : arg === "today"
            ? { mode: "today" }
            : {},
      );
      break;
    case "day":
      await go(1, { day_filter: id });
      break;
    case "platform":
      await go(1, { platform: arg });
      break;
    case "brief":
      await go(1, { brief: id });
      break;
    case "range":
      days = id;
      paint();
      break;
    case "clear":
      await go(page);
      break;
    case "repaint":
      await load(true);
      break;
    case "detail":
      await show(id);
      break;
    case "close":
      drawer.close();
      break;
    case "star":
      await invoke("favorite", { id });
      if (drawer.open) await show(id);
      await load();
      break;
    case "toggle":
      await invoke("toggle_source", {
        id: arg,
        enabled: !view.sources.find((s) => s.id === arg)?.enabled,
      });
      await load();
      break;
    case "testNotice":
      await invoke("test_notice");
      snack("已提交给 Windows");
      break;
    case "testAI":
      if (
        confirm("将向已保存的模型发送一句测试文本，可能产生少量费用。继续？")
      ) {
        snack("测试连接中…");
        await invoke("analyze", { id: 0 });
        snack("已收到模型的有效响应");
      }
      break;
    case "analyze":
      if (
        confirm("向已保存的 AI 服务发送已授权的公开资料，可能产生费用。继续？")
      ) {
        snack("正在生成解读…");
        await invoke("analyze", { id });
        if (drawer.open && cur?.id === id) await show(id);
      }
      break;
    case "forget":
      if (confirm("从 Windows 凭据管理器删除该密钥，并停止自动解读？")) {
        await invoke("update_config", {
          cfg: view.config,
          key: "",
          remove: true,
        });
        await load();
        snack("密钥已删除");
      }
      break;
    case "quit":
      if (confirm("退出后会停止采集及定时简报。确认退出？"))
        await invoke("quit_app");
      break;
    case "clearAI":
    case "clearRead":
      if (confirm("确认清理所选本地数据？收藏和原文会保留。")) {
        await invoke("clear_data", { kind: act });
        snack("已清理");
      }
      break;
    case "notifications":
      cur = undefined;
      drawer.innerHTML = `<div class="drawerTop">应用内消息<span class="grow"></span>${ctrl("close", "X", "关闭")}</div><article>${view.notices.map((n) => `<button class="reportRow" data-do="page:${n.id.startsWith("daily") ? 3 : 1}"><small>${time(n.stamp, true)}　·　${h(n.state)}</small><h3>${h(n.title)}</h3>${h(n.body)}</button>`).join("") || empty("暂时没有通知")}</article>`;
      drawer.showModal();
      break;
    case "role":
      filter.mode = arg;
      filter.offset = 0;
      await load();
      break;
    case "next":
    case "back":
      filter.offset += act === "next" ? 50 : -50;
      await load(true);
      break;
  }
}
drawer.addEventListener("close", () => {
  if (drawer.querySelector("#snack")) document.body.append($("#snack"));
  if (cur) {
    if (page !== 6) load().catch(snack);
    cur = undefined;
  }
});
drawer.onclick = (e) => {
  if (e.target === drawer && e.clientX < drawer.getBoundingClientRect().left)
    drawer.close();
};
document.addEventListener("click", (e) => {
  const el = (e.target as HTMLElement).closest<HTMLElement>("[data-do]");
  if (el && view) {
    e.preventDefault();
    action(el).catch(snack);
  }
});
document.addEventListener("submit", (e) => {
  e.preventDefault();
  save().catch(snack);
});
document.addEventListener("change", (e) => {
  const el = e.target as HTMLInputElement;
  if (el.id === "briefPick") {
    chosen = Number(el.value);
    paint();
    return;
  }
  if (el.dataset.date) {
    const end = el.dataset.date === "before";
    filter[end ? "before" : "after"] = el.value
      ? Date.parse(el.value) / 1000 - 28800 + (end ? 86400 : 0)
      : 0;
  } else if (el.dataset.filter) {
    const key = el.dataset.filter;
    Object.assign(filter, {
      [key]: ["severity", "topic"].includes(key) ? Number(el.value) : el.value,
    });
  } else return;
  filter.offset = 0;
  load().catch(snack);
});
let timer = 0;
document.addEventListener("input", (e) => {
  const el = e.target as HTMLInputElement;
  if (el.id !== "keyword") return;
  filter.text = el.value;
  filter.offset = 0;
  clearTimeout(timer);
  const p = page;
  timer = window.setTimeout(async () => {
    if (p !== page) return;
    const focus = document.activeElement === el;
    await load();
    if (focus && page === p) $("#keyword")?.focus();
  }, 300);
});
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey && e.key.toLowerCase() === "k" && !drawer.open && page !== 6) {
    e.preventDefault();
    go(1)
      .then(() => $("#keyword").focus())
      .catch(snack);
  }
});
let changeTimer = 0;
function changed() {
  clearTimeout(changeTimer);
  changeTimer = window.setTimeout(() => {
    if (
      !view ||
      drawer.open ||
      page === 6 ||
      document.activeElement?.tagName === "INPUT" ||
      ($("#scroll").scrollTop > 80 && $("#changes"))
    ) {
      if ($("#changes")) $("#changes").hidden = false;
      return;
    }
    load().catch(snack);
  }, 180);
}
$("#scroll").addEventListener("scroll", remember, { passive: true });
window.addEventListener("focus", changed);
listen("changed", changed).catch(snack);
load().catch((e) => {
  $("#body").textContent = "无法读取本地记录　" + String(e);
});
