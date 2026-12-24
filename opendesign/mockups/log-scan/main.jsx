import React, { useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  Server,
  Boxes,
  EyeOff,
  Sparkles,
  Plug,
  ScanLine,
  FileClock,
  GitPullRequest,
  ChevronRight,
  RefreshCw,
  CalendarDays,
  Plus,
  Search,
  Menu,
  BookOpen,
  Check,
  CircleAlert,
  TriangleAlert,
  ArrowUpRight,
  Layers,
  PanelLeft,
  ShieldCheck,
  UsersRound,
  LogOut,
  Activity,
} from "lucide-react";
import "@fontsource/fira-sans/latin-500.css";
import "@fontsource/fira-sans/latin-600.css";
import "@fontsource/fira-code/latin-400.css";
import "./style.css";
import { Session, Accounts, Brand } from "./Accounts";
import Evidence from "./Evidence";
import Charts from "./Charts";
import { names, Config, Scan, Repair } from "./Forms";
import {
  Select,
  api,
  options,
  num,
  time,
  statuses,
  Dialog,
  Empty,
  Badge,
  fmt,
} from "./shared";

const nav = [
  ["home", "监控概览", LayoutDashboard],
  ["issues", "异常分析", Activity],
  ["tasks", "修复任务", GitPullRequest],
  ["scans", "读取记录", FileClock],
  ["project", "项目管理", Boxes],
  ["server", "服务器", Server],
  ["provider", "AI 设置", Sparkles],
  ["auto", "自动化集成", Plug],
  ["audit", "操作审计", ShieldCheck],
  ["users", "用户管理", UsersRound],
];
const taskNames = {
  success: "成功",
  queued: "排队中",
  awaiting_review: "等待审核",
  running: "执行中",
  editing: "修改代码",
  committing: "提交代码",
  testing: "测试中",
  merging: "合并中",
  pushing: "推送中",
  cancelling: "取消中",
  failed: "失败",
  cancelled: "已取消",
};
function IssueList({ d, short, open, all, initial, busy, ignore }) {
  const [q, search] = useState(""),
    [level, set] = useState(["ERROR", "WARN"].includes(initial) ? initial : ""),
    [status, mark] = useState(initial === "待处理" ? initial : ""),
    [limit, more] = useState(40);
  const list = d.issues.filter(
    (i) =>
      (!level || level === i.level) &&
      (status ? status === i.status : i.status !== "已忽略") &&
      i.title.toLowerCase().includes(q.toLowerCase()),
  );
  return (
    <section className="panel">
      {short ? (
        <div className="heading">
          <h2>最近异常</h2>
          <button className="plain" onClick={all}>
            查看全部
            <ChevronRight size={15} />
          </button>
        </div>
      ) : (
        <div className="tools">
          <label className="search">
            <Search size={16} />
            <input
              aria-label="搜索异常"
              placeholder="搜索异常摘要"
              value={q}
              onChange={(e) => search(e.target.value)}
            />
          </label>
          <Select
            label="级别"
            value={level}
            onChange={set}
            options={[["", "全部级别"], "ERROR", "WARN"]}
          />
          <Select
            label="状态"
            value={status}
            onChange={mark}
            options={[["", "未忽略"], ...statuses]}
          />
        </div>
      )}
      <div className="table">
        <table>
          <thead>
            <tr>
              {[
                "级别",
                "异常摘要",
                "所属项目",
                "次数",
                "最近发生",
                "状态",
                "操作",
              ].map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {list.slice(0, short ? 6 : limit).map((i) => {
              const s = d.map[i.source],
                err = i.level === "ERROR";
              return (
                <tr key={i.id} onClick={() => open(i)}>
                  <td>
                    <span className={"level " + (err ? "red" : "gold")}>
                      {err ? <CircleAlert /> : <TriangleAlert />}
                      {i.level}
                    </span>
                  </td>
                  <td className="summary">
                    <button className="plain title" title={i.title}>
                      {i.title}
                    </button>
                  </td>
                  <td>{d.map[s.project].name}</td>
                  <td className="mono">{num(i.count)}</td>
                  <td className="mono muted">{time(i.recent)}</td>
                  <td>
                    <Badge status={i.status} />
                  </td>
                  <td>
                    <button className="plain ai">
                      <Sparkles />
                      {i.ai === "完成"
                        ? "查看诊断"
                        : d.admin
                          ? "AI 分析"
                          : "查看详情"}
                    </button>
                    {d.admin && i.status !== "已忽略" && (
                      <button
                        className="plain ignore"
                        disabled={busy}
                        onClick={(event) => {
                          event.stopPropagation();
                          ignore(i.id);
                        }}
                      >
                        <EyeOff size={15} />
                        忽略
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {!list.length && <Empty>当前范围没有匹配的异常</Empty>}
      {!short && limit < list.length && (
        <button className="plain" onClick={() => more(limit + 40)}>
          加载更多
        </button>
      )}
    </section>
  );
}
function Issue({ d, item, run, busy, open }) {
  const [info, set] = useState(null),
    [page, jump] = useState(0),
    [status, mark] = useState(item.status),
    [note, write] = useState(item.note);
  const s = d.map[item.source],
    [provider, choose] = useState(s.provider || d.providers[0]?.id || ""),
    p = d.map[provider];
  const [model, change] = useState(p?.model || ""),
    [engine, mode] = useState(p?.engine || "direct");
  const url = "issue/" + item.id;
  async function load(n = page) {
    set(await api(url + "?page=" + n));
    jump(n);
  }
  useEffect(() => {
    run(() => load());
  }, []);
  if (!info) return null;
  return (
    <fieldset disabled={busy}>
      <div>
        <b>
          {d.map[s.project].name} / {s.side} / {s.name}
        </b>
        <h3>{item.title}</h3>
        <small>
          累计 {item.amount} 次　首次 {time(item.first, true)}　最近{" "}
          {time(item.last, true)}
        </small>
      </div>
      <section className="evidenceList">
        <h3>请求与脱敏日志</h3>
        {info.events.map((e, index) => (
          <details key={e.id} open={index === 0}>
            <summary>
              {time(e.ts, true)} · {e.request?.reqId || e.file}{" "}
              {e.request?.status && " · HTTP " + e.request.status}
            </summary>
            <Evidence event={e} sources={d.map} />
            <details className="rawSample" open={!e.request?.route}>
              <summary>
                脱敏原文 · {e.file} @ {e.offset} B · 读取 #{e.scan}
              </summary>
              <pre>{e.sample}</pre>
            </details>
          </details>
        ))}
      </section>
      {item.amount > 20 && (
        <div className="actions">
          <button disabled={!page} onClick={() => run(() => load(page - 1))}>
            上一页
          </button>
          {page + 1}
          <button
            disabled={(page + 1) * 20 >= item.amount}
            onClick={() => run(() => load(page + 1))}
          >
            下一页
          </button>
        </div>
      )}
      {d.admin ? (
        <>
          <div className="row">
            <Select
              label="处理状态"
              value={status}
              onChange={mark}
              options={statuses}
            />
            <input
              className="grow"
              aria-label="处理备注"
              placeholder="处理备注"
              value={note}
              onChange={(e) => write(e.target.value)}
            />
            <button
              onClick={() =>
                run(async () => {
                  await api(url + "/update", { status, note });
                  await load();
                })
              }
            >
              <Check />
              保存
            </button>
          </div>
          <h3>AI 诊断</h3>
          {s.demo ? (
            <small>演示模式仅运行本地规则，不向外部传送数据。</small>
          ) : (
            <>
              <div className="cols">
                <Select
                  label="供应商"
                  value={provider}
                  onChange={(id) => {
                    choose(id);
                    change(d.map[id].model);
                    mode(d.map[id].engine);
                  }}
                  options={
                    d.providers.length
                      ? options(d.providers)
                      : [["", "请先配置供应商"]]
                  }
                />
                <Select
                  label="诊断方式"
                  value={engine}
                  onChange={mode}
                  options={[
                    ["direct", "模型直连"],
                    ["dsh", "DSH Agent"],
                  ]}
                />
              </div>
              <label>
                模型 ID
                <input value={model} onChange={(e) => change(e.target.value)} />
              </label>
              <small>
                将发送最近 3
                条以内的脱敏样本及其关联记录，可能包含同项目其他日志源的摘要。请先核对第一页的内容。
              </small>
            </>
          )}
          <div className="row">
            <button
              className="primary"
              disabled={!s.demo && !provider}
              onClick={() =>
                run(async () => {
                  try {
                    await api(url + "/diagnose", { provider, model, engine });
                  } finally {
                    await load();
                  }
                })
              }
            >
              <Sparkles />
              开始分析
            </button>
            {!s.demo && info.history.some((a) => a.state === "完成") && (
              <button onClick={() => open("repair", { id: item.id })}>
                <GitPullRequest />
                发起修复
              </button>
            )}
          </div>
        </>
      ) : (
        <>
          <div className="row">
            <Badge status={item.status} />
            {item.note}
          </div>
          <h3>诊断记录</h3>
          {!info.history.length && <small>暂无诊断记录</small>}
        </>
      )}
      {info.history.map((a, i) => (
        <details key={a.id} open={i === 0}>
          <summary>
            {a.model} · {time(a.ts)} · {a.state}
          </summary>
          <pre>{a.result}</pre>
        </details>
      ))}
    </fieldset>
  );
}
function Health({ d, id }) {
  const latest = d.health?.find((v) => v.source === id);
  if (!latest) return <small>尚未进行增量读取</small>;
  return (
    <small className={latest.error ? "red" : ""}>
      最近增量 {time(latest.ts)} · {latest.state} · {latest.lines} 行{" "}
      {latest.error}
    </small>
  );
}
function AutomationStatus({ d, source, run, busy }) {
  const recent = d.health.find((h) => h.source === source.id);
  const next = recent && recent.ts + source.interval * 60;
  const groups = (d.batches || []).filter((b) => b.source === source.id);
  return (
    <>
      {source.enabled && !!source.interval && (
        <small>
          下次采集　
          {next && next > Date.now() / 1000 ? time(next, true) : "等待调度"}
        </small>
      )}
      {source.triage && (
        <small className="green">
          AI 筛选 · {source.fix ? "自动提交 AutoDev" : "仅分析"} · 发布后观察{" "}
          {source.watchMinutes} 分钟
        </small>
      )}
      {groups.map((b) => (
        <div key={b.state} className="row">
          <small className={b.state === "重试中" ? "gold" : ""}>
            {b.state === "完成"
              ? "最近筛选"
              : "AI " + b.state + " " + b.count + " 批"}
            {b.detail && " · " + b.detail}
            {b.state === "重试中" && " · " + time(b.due, true) + " 重试"}
            {b.state !== "完成" &&
              (!source.enabled || !source.triage) &&
              "（已暂停）"}
          </small>
          {source.enabled && source.triage && b.state === "重试中" && (
            <button
              className="plain green"
              disabled={busy}
              onClick={() =>
                run(() => api("automation/retry", { source: source.id }))
              }
            >
              用当前模型重试
            </button>
          )}
        </div>
      ))}
    </>
  );
}
function Management({ d, tab, open, go, run, busy }) {
  const add = (kind, item = {}) => open("config", { kind, ...item });
  if (tab === "project")
    return (
      <>
        {d.projects.map((p) => (
          <section className="panel" key={p.id}>
            <div className="heading">
              <h2>
                {p.name} <small>{p.environment || "演示"}</small>
              </h2>
              {!p.demo && (
                <div className="row">
                  <button onClick={() => add("project", p)}>编辑项目</button>
                  <button onClick={() => add("source", { project: p.id })}>
                    <Plus />
                    日志源
                  </button>
                </div>
              )}
            </div>
            {!d.sources.some((s) => s.project === p.id) && (
              <Empty>请添加前端或后端日志源</Empty>
            )}
            {d.sources
              .filter((s) => s.project === p.id)
              .map((s) => (
                <div className="record" key={s.id}>
                  <div className="grow">
                    <b>
                      {s.side} · {s.name}
                    </b>
                    　
                    {!s.enabled
                      ? "已停用"
                      : s.interval
                        ? "每 " + s.interval + " 分钟"
                        : "手动采集"}
                    　{d.map[s.server].name}
                    <small>
                      {s.path.replace(/\/+$/, "")}/
                      {(s.rules ?? [s]).map((rule) => rule.pattern).join("、")}{" "}
                      · {s.limit} KiB · {s.zone}
                    </small>
                    <Health d={d} id={s.id} />
                    {!s.demo && (
                      <AutomationStatus
                        d={d}
                        source={s}
                        run={run}
                        busy={busy}
                      />
                    )}
                  </div>
                  {!s.demo && (
                    <button onClick={() => add("source", s)}>编辑</button>
                  )}
                  <button disabled={!s.enabled} onClick={() => open("scan", s)}>
                    读取
                  </button>
                </div>
              ))}
          </section>
        ))}
        {!d.projects.length && (
          <Empty>
            先添加项目，再为各应用配置日志源。
            <button onClick={() => add("project")}>添加项目</button>
          </Empty>
        )}
      </>
    );
  if (tab === "scans")
    return (
      <section className="panel">
        {!d.scans.length && <Empty>还没有读取记录</Empty>}
        {d.scans.map((r) => (
          <details className="record" key={r.id}>
            <summary>
              #{r.id}　{time(r.ts, true)}　{d.map[d.map[r.source].project].name}{" "}
              / {d.map[r.source].name}　{r.scope || "增量"}　{r.lines} 行 ·{" "}
              {r.bytes} B · 命中 {r.hits} · 新增 {r.added}　
              <b className={r.error ? "red" : "green"}>{r.state}</b>
            </summary>
            <pre>
              {r.path}
              {"\n"}
              {r.error ||
                JSON.parse(r.files)
                  .map(
                    (f) =>
                      f.name +
                      "  [" +
                      f.key +
                      "]  " +
                      f.reason +
                      "  " +
                      f.start +
                      " → " +
                      f.end +
                      " / " +
                      f.size +
                      " B  " +
                      f.lines +
                      " 行 · " +
                      f.hits +
                      " 条异常",
                  )
                  .join("\n")}
            </pre>
            {d.admin && (
              <button onClick={() => open("scan", { id: r.source })}>
                读取此源
              </button>
            )}
          </details>
        ))}
      </section>
    );
  if (tab === "tasks")
    return (
      <section className="panel">
        {!d.tasks.length && (
          <Empty>
            暂无修复任务。完成正式项目的 AI 诊断后可发起修复。
            <button onClick={() => go("issues")}>查看异常</button>
          </Empty>
        )}
        {d.tasks.map((t) => (
          <div key={t.id} className="record">
            <div className="grow">
              <b>{t.title}</b>
              <small>
                {time(t.ts, true)} · {taskNames[t.state] || t.state}　{t.detail}
              </small>
              <small>
                {t.automatic ? "自动提交" : "手动提交"} ·{" "}
                {d.map[t.source]?.name}
                {t.recurrence
                  ? " · 已复发 " + time(t.recurrence, true)
                  : t.verified
                    ? " · 观察期未复发 " + time(t.verified, true)
                    : t.deployed
                      ? " · 发布后观察中 " + time(t.deployed, true)
                      : t.state === "success" && !t.deployment
                        ? " · 尚未收到发布回执"
                        : ""}
              </small>
              {t.error && (
                <div className="row">
                  <small className="gold">
                    {t.error} · 第 {t.attempts} 次失败 · {time(t.due, true)}{" "}
                    重试
                  </small>
                  <button
                    className="plain green"
                    disabled={busy}
                    onClick={() =>
                      run(() => api("automation/retry", { task: t.id }))
                    }
                  >
                    立即重试
                  </button>
                </div>
              )}
              {t.deployment && <pre>{fmt(JSON.parse(t.deployment))}</pre>}
              <details>
                <summary>任务请求</summary>
                <pre>{fmt(JSON.parse(t.payload))}</pre>
              </details>
            </div>
            {t.remote && (
              <a
                href={t.url + "/tasks/" + t.remote}
                target="_blank"
                rel="noreferrer"
              >
                审核与部署
                <ArrowUpRight size={16} />
              </a>
            )}
            {(t.remote || t.state === "需核对") && (
              <button
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    const bind =
                      t.remote ||
                      window.prompt("请核对 AutoDev 中对应的任务 ID");
                    if (bind) await api("sync", { id: t.id, bind });
                  })
                }
              >
                同步进度
              </button>
            )}
          </div>
        ))}
      </section>
    );
  if (tab === "audit")
    return (
      <section className="panel">
        {!d.audit.length && <Empty>暂无操作记录</Empty>}
        {d.audit.map((a) => (
          <div className="record" key={a.id}>
            <small>{time(a.ts, true)}</small>
            <b>{a.action}</b>
            {a.detail}
          </div>
        ))}
      </section>
    );
  const list = d.configs.filter((v) => v.kind === tab);
  return (
    <section className="panel">
      {tab === "provider" && d.aiLimits && (
        <div className="record">
          <b>最大并发数</b>
          <span>
            {d.aiLimits.shared
              ? `DSH 与模型直连共用 ${d.aiLimits.shared} 个名额`
              : `DSH ${d.aiLimits.dsh} · 模型直连 ${d.aiLimits.direct}`}
          </span>
        </div>
      )}
      {list.map((v) => (
        <div className="record" key={v.id}>
          <div className="grow">
            <b>{v.name}</b>
            <small>
              {v.url || v.host}　
              {v.authMode === "key"
                ? "任务 API Key"
                : v.model || v.username || v.user}
              　{v.engine === "dsh" ? "DSH" : v.engine ? "模型直连" : ""}
              {v.hasKey ? " · 凭据已加密" : ""}
            </small>
          </div>
          {v.id === "local" ? (
            <small>{d.local}</small>
          ) : (
            <button onClick={() => add(tab, v)}>编辑与测试</button>
          )}
        </div>
      ))}
      {!list.length && (
        <Empty>
          {tab === "auto"
            ? "使用任务 API Key 连接 AutoDev，将可修复问题提交至绑定项目。"
            : "添加 OpenAI 兼容供应商，选择模型直连或 DSH。"}
          <button onClick={() => add(tab)}>添加{names[tab]}</button>
        </Empty>
      )}
    </section>
  );
}
function App({ user, logout, changed, logoutError, themeSwitch }) {
  const menus = user.admin
    ? nav
    : nav.filter(([key]) => ["home", "issues", "scans", "users"].includes(key));
  const [requested, switchTab] = useState(location.hash.slice(1) || "home"),
    [mobile, toggle] = useState(false),
    [mini, fold] = useState(false);
  const [demo, mode] = useState(localStorage.mode !== "real"),
    [project, choose] = useState(""),
    [hours, range] = useState("24"),
    [date, setDate] = useState("");
  const [offline, setOffline] = useState(false);
  const [d, setData] = useState(null),
    [modal, show] = useState(null),
    [busy, setBusy] = useState(false),
    [error, warn] = useState(""),
    [toast, say] = useState(""),
    [initial, preset] = useState("");
  const seq = useRef(0);
  const page = menus.find((v) => v[0] === requested) || menus[0];
  const tab = page[0];
  const dashboard = ["home", "issues"].includes(tab);
  function go(t, filter = "") {
    location.hash = t;
    switchTab(t);
    preset(filter);
    toggle(false);
    warn("");
    window.scrollTo(0, 0);
  }
  function switchMode(v) {
    preset("");
    localStorage.mode = v ? "demo" : "real";
    mode(v);
    choose("");
    setDate("");
  }
  function open(type, item = {}) {
    show({ type, item });
    warn("");
  }
  function finish(msg, t) {
    show(null);
    say(msg);
    if (t) go(t);
  }
  async function reload() {
    const ticket = ++seq.current;
    const until = date
      ? Math.floor(new Date(date + "T23:59:59").getTime() / 1000)
      : 0;
    const r = await api(
      "state?demoMode=" +
        demo +
        "&hours=" +
        (date ? 24 : hours) +
        "&project=" +
        (dashboard ? project : "") +
        "&until=" +
        until,
    );
    if (seq.current !== ticket) return;
    r.admin = user.admin;
    r.map = Object.fromEntries(r.configs.map((v) => [v.id, v]));
    const by = (k) => r.configs.filter((v) => v.kind === k);
    r.projects = by("project").filter((p) => !!p.demo === demo);
    r.sources = by("source").filter((s) => !!s.demo === demo);
    r.servers = by("server");
    r.providers = by("provider");
    setOffline(false);
    setData(r);
  }
  async function run(fn) {
    setBusy(true);
    warn("");
    try {
      await fn();
    } catch (e) {
      warn(e.message);
    } finally {
      try {
        await reload();
      } catch (e) {
        warn(e.message);
      }
      setBusy(false);
    }
  }
  useEffect(() => {
    const f = () => {
      switchTab(location.hash.slice(1) || "home");
      toggle(false);
    };
    window.addEventListener("hashchange", f);
    return () => window.removeEventListener("hashchange", f);
  }, []);
  useEffect(() => {
    const fn = () =>
      reload().catch((e) => {
        setOffline(true);
        warn(e.message);
      });
    fn();
    const id = setInterval(fn, 30000);
    return () => clearInterval(id);
  }, [demo, hours, project, date, dashboard, tab === "users"]);
  useEffect(() => {
    if (toast) {
      const id = setTimeout(() => say(""), 3500);
      return () => clearTimeout(id);
    }
  }, [toast]);
  if (!d) return <div className="empty">{error || "载入工作台…"}</div>;
  const count = d.issues.filter((i) => i.status === "待处理").length;
  const add = () => {
    if (tab === "project" && demo) switchMode(false);
    open("config", { kind: tab });
  };
  const props = { d, busy, run, finish, open, item: modal?.item };
  if (modal?.type === "scan" && dashboard && project)
    props.d = { ...d, sources: d.sources.filter((s) => s.project === project) };
  return (
    <div className={"app " + (mobile ? "mobile " : "") + (mini ? "mini" : "")}>
      {mobile && <div className="scrim" onClick={() => toggle(false)} />}
      <aside>
        <Brand />
        <nav>
          {menus.map(([key, name, Icon], i) => (
            <React.Fragment key={key}>
              {["home", "project", user.admin ? "provider" : "users"].includes(
                key,
              ) && (
                <small>
                  {i === 0 ? "工作空间" : i === 4 ? "资源管理" : "系统配置"}
                </small>
              )}
              <button
                title={name}
                aria-current={tab === key ? "page" : undefined}
                onClick={() => go(key)}
              >
                <Icon />
                <span>{name}</span>
                {key === "issues" && count > 0 && <em>{count}</em>}
              </button>
            </React.Fragment>
          ))}
        </nav>
        <div className="sidefoot">
          <button
            className="plain"
            onClick={() => open("help")}
            title="使用指南"
          >
            <BookOpen />
            <span>使用指南</span>
          </button>
          <div className="account">
            <button
              className="plain identity"
              title={user.username}
              onClick={() => go("users")}
            >
              <b>{user.username.slice(0, 2).toUpperCase()}</b>
              <span>
                {user.username}
                <small>{user.admin ? "管理员" : "普通用户"}</small>
              </span>
            </button>
            <button
              className="plain signout"
              title="退出登录"
              aria-label="退出登录"
              onClick={logout}
            >
              <LogOut />
            </button>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="plain desktop"
            aria-label="折叠侧栏"
            onClick={() => fold(!mini)}
          >
            <PanelLeft />
          </button>
          <button
            className="plain phone"
            aria-label="导航"
            onClick={() => toggle(!mobile)}
          >
            <Menu />
          </button>
          <span className="crumb">
            日志分析平台
            <ChevronRight size={14} />
          </span>
          {page[1]}
          <div className="grow" />
          <span className={"online " + (offline ? "red" : "")}>
            <i />
            {offline ? "连接中断" : "服务在线"}
          </span>
          {themeSwitch}
          <Select
            label="工作区"
            options={[
              ["demo", "演示空间"],
              ["real", "正式空间"],
            ]}
            value={demo ? "demo" : "real"}
            onChange={(v) => switchMode(v === "demo")}
          />
          <button
            className="plain"
            aria-label="刷新数据"
            disabled={busy}
            onClick={() => run(async () => say("已刷新"))}
          >
            <RefreshCw className={busy ? "spin" : ""} />
          </button>
        </header>
        <div className="content">
          <div className="top">
            <h1>{page[1]}</h1>
            <div className="row">
              {dashboard && (
                <>
                  <Select
                    label="项目筛选"
                    icon={Layers}
                    value={project}
                    options={[["", "全部项目"], ...options(d.projects)]}
                    onChange={choose}
                  />
                  <Select
                    label="时间范围"
                    icon={CalendarDays}
                    options={[
                      [1, "近 1 小时"],
                      [6, "近 6 小时"],
                      [24, "近 24 小时"],
                      [168, "近 7 天"],
                      [720, "近 30 天"],
                      ["date", "按日期"],
                    ]}
                    value={date ? "date" : hours}
                    onChange={(v) => {
                      if (v === "date")
                        setDate(new Date().toLocaleDateString("sv-SE"));
                      else {
                        setDate("");
                        range(v);
                      }
                    }}
                  />
                  {date && (
                    <input
                      type="date"
                      aria-label="日志日期"
                      value={date}
                      onChange={(e) => setDate(e.target.value)}
                    />
                  )}
                </>
              )}
              {user.admin && (dashboard || tab === "scans") && (
                <button
                  className="primary"
                  onClick={() =>
                    d.sources.length ? open("scan") : go("project")
                  }
                >
                  <ScanLine />
                  {d.sources.length ? "读取日志" : "接入项目"}
                </button>
              )}
              {user.admin && names[tab] && !(tab === "auto" && d.map.auto) && (
                <button className="primary" onClick={add}>
                  <Plus />
                  添加{names[tab]}
                </button>
              )}
            </div>
          </div>
          {logoutError && (
            <div className="message red" role="alert">
              {logoutError}
            </div>
          )}
          {error && !modal && (
            <div role="alert" className="message red">
              {error}
            </div>
          )}
          {tab === "home" && d.health?.some((v) => v.error) && (
            <button className="message red" onClick={() => go("scans")}>
              <CircleAlert />
              部分日志源读取失败，查看读取记录
              <ChevronRight />
            </button>
          )}
          {tab === "home" && (
            <Charts
              d={d}
              choose={(v) => {
                if (v === null) go("project");
                else {
                  choose(v);
                  go("issues");
                }
              }}
              filter={(v) => go("issues", v)}
            />
          )}
          {tab === "users" ? (
            <Accounts
              user={user}
              logout={logout}
              changed={changed}
              revision={d.end}
            />
          ) : dashboard ? (
            <IssueList
              key={tab + initial}
              d={d}
              short={tab === "home"}
              initial={initial}
              busy={busy}
              ignore={(id) =>
                run(async () => {
                  await api(`issue/${id}/update`, { status: "已忽略" });
                  say("已忽略，可在异常分析中筛选「已忽略」查看");
                })
              }
              open={(i) => open("issue", i)}
              all={() => go("issues")}
            />
          ) : (
            <Management {...props} tab={tab} go={go} />
          )}
        </div>
      </main>
      {toast && (
        <div className="toast" role="status">
          <Check />
          {toast}
        </div>
      )}
      {modal && (
        <Dialog
          key={modal.type}
          title={
            modal.type === "config"
              ? (modal.item.id ? "编辑" : "添加") + names[modal.item.kind]
              : {
                  help: "使用指南",
                  scan: "读取日志",
                  issue: "异常详情",
                  repair: "提交 AutoDev 修复",
                }[modal.type]
          }
          busy={busy}
          error={error}
          wide={["issue", "repair"].includes(modal.type)}
          close={() => {
            show(null);
            warn("");
          }}
        >
          {modal.type === "config" && <Config {...props} />}
          {modal.type === "scan" && <Scan {...props} />}
          {modal.type === "issue" && <Issue {...props} />}
          {modal.type === "repair" && <Repair {...props} iid={modal.item.id} />}
          {modal.type === "help" && !user.admin && (
            <p>
              可在监控概览筛选项目和日期，在异常分析查看日志样本、诊断记录，在用户管理修改自己的密码。需要采集日志或发起修复时，请联系管理员。
            </p>
          )}
          {modal.type === "help" && user.admin && (
            <>
              <h3>1　接入项目</h3>
              <p>
                切换到正式空间。添加 SSH 服务器或将日志放到 {d.local}
                ，在项目管理中添加项目和日志源，测试匹配。按日志源填写采集间隔，0
                为手动，1 至 1440 为间隔分钟数。
              </p>
              <h3>2　读取并诊断</h3>
              <p>
                在 AI
                设置中选择供应商、模型和调用方式。在工作台读取日志，查看读取记录中的文件与字节范围。项目与日志源均可填写
                AI 分析指令。启用 AI
                筛选后，所有新增日志行会先脱敏，再分批分析。
              </p>
              <h3>3　修复与发布</h3>
              <p>
                连接 AutoDev，在项目中绑定项目
                ID，按需指定重点组件。可手动预览并提交，或在日志源开启自动提交修复。在
                AutoDev 完成审核。开启 AI
                筛选的日志源会同步新任务进度，发布成功后按设定时长复查，复发时重新打开。
              </p>
              <button
                className="primary"
                onClick={() => {
                  switchMode(false);
                  finish("已进入正式空间", "project");
                }}
              >
                进入正式空间
              </button>
            </>
          )}
        </Dialog>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")).render(
  <Session>{(props) => <App {...props} />}</Session>,
);
