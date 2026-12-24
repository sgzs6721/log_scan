import React, { useState } from "react";
import {
  Check,
  Plus,
  Trash2,
  TestTubeDiagonal,
  ArrowRight,
  ScanLine,
} from "lucide-react";
import { Select, api, options, fmt } from "./shared";
export const names = {
  project: "项目",
  source: "日志源",
  provider: "AI 供应商",
  auto: "AutoDev 连接",
  server: "服务器",
};
const matchModes = [
  ["exact", "文件名"],
  ["glob", "通配符"],
  ["regex", "正则表达式"],
];
const examples = { exact: "app.log", glob: "*.log", regex: "app-.*[.]log" };

function FileRules({ rules, onChange }) {
  const update = (index, patch) =>
    onChange(
      rules.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)),
    );
  return (
    <div className="fileRules">
      {rules.map(({ mode, pattern }, index) => (
        <div className="fileRule" key={index}>
          <label>
            {!index && "匹配方式"}
            <Select
              label={index ? `匹配方式 ${index + 1}` : "匹配方式"}
              options={matchModes}
              value={mode}
              onChange={(mode) => update(index, { mode })}
            />
          </label>
          <label>
            {!index && "文件名规则"}
            <input
              aria-label={index ? `文件名规则 ${index + 1}` : "文件名规则"}
              autoComplete="off"
              placeholder={examples[mode]}
              maxLength={180}
              value={pattern}
              onChange={(e) => update(index, { pattern: e.target.value })}
            />
          </label>
          {rules.length > 1 && (
            <button
              className="plain"
              aria-label={`删除第 ${index + 1} 条规则`}
              title="删除这条规则"
              onClick={() => onChange(rules.filter((_, i) => i !== index))}
            >
              <Trash2 />
            </button>
          )}
        </div>
      ))}
      <div className="row">
        {rules.length < 200 && (
          <button
            className="plain green"
            onClick={() => onChange([...rules, { mode: "exact", pattern: "" }])}
          >
            <Plus />
            添加日志
          </button>
        )}
        <small>匹配任一规则即可，同一文件只读取一次</small>
      </div>
    </div>
  );
}

export function Config({ d, item, run, finish, busy }) {
  const [v, set] = useState({
    user: "",
    port: 22,
    side: "后端",
    project: d.projects[0]?.id || "",
    server: "local",
    zone: "Asia/Shanghai",
    limit: 1024,
    interval: 0,
    watchMinutes: 60,
    fixAgent: true,
    warn: true,
    enabled: true,
    engine: "direct",
    repos: [],
    provider: d.providers[0]?.id || "",
    ...item,
    ...(item.kind === "auto" && {
      authMode: item.authMode || (item.username ? "account" : "key"),
    }),
    ...(item.kind === "source" && {
      rules: item.rules ?? [
        { mode: item.mode ?? "exact", pattern: item.pattern ?? "" },
      ],
    }),
  });
  const [result, show] = useState(null),
    [remote, load] = useState(null),
    [list, models] = useState([]),
    [del, confirm] = useState(false);
  const k = v.kind;
  const keyMode = d.map.auto?.authMode === "key";
  function change(key, value) {
    show(null);
    const next = { ...v, [key]: value };
    if (key === "authMode") next.secret = "";
    if (key === "project") {
      next.repos = [];
      next.fix = false;
    }
    if (key === "triage") {
      next.auto = false;
      if (!value) next.fix = false;
    }
    if (!next.fix && v.kind === "source") next.deployVersion = "";
    set(next);
  }
  function input(key, label, placeholder = "", type = "text", extra = {}) {
    return (
      <label>
        {label}
        <input
          type={type}
          autoComplete={type === "password" ? "new-password" : "off"}
          placeholder={placeholder}
          value={v[key] ?? ""}
          onChange={(e) => change(key, e.target.value)}
          {...extra}
        />
      </label>
    );
  }
  function select(key, label, values) {
    return (
      <label>
        {label}
        <Select
          label={label}
          options={values}
          value={v[key] || ""}
          onChange={(x) => change(key, x)}
        />
      </label>
    );
  }
  function instructions(label, placeholder) {
    return (
      <label>
        {label}
        <textarea
          rows={4}
          maxLength={2000}
          value={v.instructions || ""}
          placeholder={placeholder}
          onChange={(event) => change("instructions", event.target.value)}
        />
      </label>
    );
  }
  function check(key, label) {
    return (
      <label className="check">
        <input
          type="checkbox"
          checked={v[key] || false}
          onChange={(e) => change(key, e.target.checked)}
        />
        {label}
      </label>
    );
  }
  const target = remote?.projects.find(
    (p) => p.id === d.map[v.project]?.remote,
  );
  const unavailable =
    remote && v.remote && !remote.projects.some((p) => p.id === v.remote);
  const loadRemote = (
    <button
      onClick={() =>
        run(async () => load(await api("config/probe", d.map.auto)))
      }
    >
      加载 AutoDev 项目与组件
    </button>
  );
  const probe = () =>
    run(async () => {
      const r = await api("config/probe", v);
      show(
        r.files
          ? [
              `匹配到 ${r.files.length} 个文件`,
              ...r.files.map((f) => f.name + " · " + f.size + " B"),
              ...(r.unmatched ?? []).map(
                (pattern) => "未匹配到文件 · " + pattern,
              ),
            ].join("\n")
          : k === "auto"
            ? "已连接，可访问 " +
              r.projects.length +
              " 个项目" +
              (v.authMode === "key" && !r.dsh
                ? "。此站点未配置 DSH，请在日志源关闭修复使用 DSH，改用模型直连。"
                : "")
            : "模型调用成功",
      );
    });
  const saved =
    v.hasKey &&
    v.url === item.url &&
    (k !== "auto" ||
      (v.authMode === (item.authMode || "account") &&
        (v.authMode === "key" || v.username === item.username)))
      ? "留空保留现有凭据"
      : "";
  return (
    <fieldset disabled={busy}>
      {k !== "auto" && input("name", names[k] + "名称")}
      {k === "project" && (
        <>
          {input("environment", "运行环境", "生产")}
          {input("stack", "技术栈", "例如 Spring Boot、MySQL、Vue", "text", {
            maxLength: 300,
          })}
          {instructions(
            "项目 AI 分析指令",
            "说明业务规则、重点排查的异常，以及可以忽略的正常行为。",
          )}
          {d.map.auto ? (
            loadRemote
          ) : (
            <p>
              可先填写项目 ID，稍后在「自动化集成」配置 AutoDev 的任务 API Key。
            </p>
          )}
          {remote
            ? select("remote", "AutoDev 项目", [
                ["", "暂不关联"],
                ...(unavailable ? [[v.remote, "未授权 · " + v.remote]] : []),
                ...options(remote.projects),
              ])
            : input("remote", "AutoDev 项目 ID（可选）")}
          {v.remote && (
            <small className={unavailable ? "gold" : ""}>
              {unavailable
                ? "当前凭据无权访问已绑定的项目，请核对项目 ID 和授权范围。"
                : "绑定后，在日志源开启「AI 筛选全部新增日志」和「自动提交可修复问题到 AutoDev」。"}
            </small>
          )}
        </>
      )}
      {k === "server" && (
        <>
          {input("host", "SSH 主机名、别名或 IPv4", "logs.example.com")}
          <div className="cols">
            {input("user", "SSH 用户名", "logreader")}
            {input("port", "端口", "", "number")}
          </div>
          <p>
            使用服务进程的 SSH 配置和已信任的主机密钥。远端需提供 Python
            3，建议使用只读账号。添加日志源时可测试连接。
          </p>
        </>
      )}
      {k === "source" && (
        <>
          <div className="cols">
            {select("project", "所属项目", options(d.projects))}
            {select("side", "应用类型", [
              "后端",
              "前端",
              "网关",
              "系统",
              "部署",
              "其他",
            ])}
          </div>
          <small>
            同项目内按链路 ID
            关联。网关、系统和部署日志还会按时间提供故障线索，关联摘要可用于 AI
            诊断。
          </small>
          {select("server", "服务器", options(d.servers))}
          {input(
            "path",
            "日志目录",
            v.server === "local" ? d.local : "/var/log/app",
          )}
          {v.server === "local" && <small>允许的本机根目录为 {d.local}</small>}
          <FileRules
            rules={v.rules}
            onChange={(rules) => change("rules", rules)}
          />
          {input("zone", "无时区时间戳的时区")}
          <div className="cols">
            {input("limit", "每次上限（KiB）", "", "number")}
            {input("interval", "采集间隔（分钟）", "0", "number", {
              min: 0,
              max: 1440,
              step: 1,
            })}
          </div>
          <div className="intervalChoices" role="group" aria-label="采集频率">
            {[0, 1, 5, 15, 30, 60].map((minutes) => (
              <button
                key={minutes}
                aria-pressed={Number(v.interval) === minutes}
                onClick={() => change("interval", minutes)}
              >
                {minutes ? minutes + " 分钟" : "手动"}
              </button>
            ))}
          </div>
          <small>
            填 0 只手动读取，填 1 至 1440 定时读取。各文件从上次位置继续。
          </small>
          <div className="row">
            {check("enabled", "启用采集")}
            {check("warn", "包含警告与 4xx")}
          </div>
          {select("provider", "默认诊断供应商", [
            ["", "手动选择"],
            ...options(d.providers),
          ])}
          {instructions(
            "日志源 AI 分析指令",
            "例如关注任务卡死、重复扣费和异常重试，忽略主动取消。与项目指令一起使用。",
          )}
          <div className="flowOptions">
            {check("triage", "AI 筛选全部新增日志")}
            {v.triage ? (
              <>
                <small>
                  增量采集会将脱敏后的新增行（含
                  INFO）、项目说明及问题历史分批发送给所选模型。按日期回查不触发。失败后自动重试。
                </small>
                {check("fix", "自动提交可修复问题到 AutoDev")}
                {v.fix && (
                  <>
                    <small>
                      仅对 AI 判定可修复的问题建任务。使用 AutoDev
                      默认模型，新建分支并验证，审核后才能合并推送。
                    </small>
                    {!d.map.auto ? (
                      <small className="gold">
                        请先在「自动化集成」连接 AutoDev。
                      </small>
                    ) : !d.map[v.project]?.remote ? (
                      <small className="gold">
                        请先编辑所属项目，绑定 AutoDev 项目。
                      </small>
                    ) : remote && !target ? (
                      <small className="gold">
                        当前凭据无权访问已绑定的项目。
                      </small>
                    ) : (
                      !v.repos.length && (
                        <small className={keyMode ? "" : "gold"}>
                          {keyMode
                            ? "未指定重点组件，将按整个项目提交。"
                            : "请在下方选择重点组件。"}
                        </small>
                      )
                    )}
                    {check("fixAgent", "修复使用 AutoDev DSH（关闭后直连）")}
                    {keyMode && remote && !remote.dsh && v.fixAgent && (
                      <small className="gold">
                        此站点未配置 DSH，请关闭上方选项改用模型直连。
                      </small>
                    )}
                    {(target?.deployment || v.deployVersion) && (
                      <label className="check">
                        <input
                          type="checkbox"
                          checked={!!v.deployVersion}
                          onChange={(e) =>
                            change(
                              "deployVersion",
                              e.target.checked ? target.deployment.version : "",
                            )
                          }
                        />
                        审核推送后自动部署
                        {target?.deployment
                          ? "到 " +
                            target.deployment.name +
                            " · " +
                            target.deployment.environment
                          : "（已绑定，请加载组件核对目标）"}
                      </label>
                    )}
                  </>
                )}
                {input(
                  "watchMinutes",
                  "发布后观察时间（分钟）",
                  "60",
                  "number",
                  { min: 1, max: 43200 },
                )}
                <small>
                  收到发布成功回执后开始观察，期间没有复发且完成增量复查后标记已解决。
                  {!Number(v.interval) &&
                    "当前为手动模式，需主动读取才能复查。"}
                </small>
              </>
            ) : (
              <>
                {check("auto", "只自动诊断规则命中的新错误")}
                {v.auto && (
                  <small>
                    每次最多 3 组，同一问题 24
                    小时内只诊断一次。仅发送脱敏错误样本。
                  </small>
                )}
              </>
            )}
          </div>
          {d.map[v.project]?.remote && (
            <>
              {d.map.auto && loadRemote}
              {target ? (
                <div>
                  重点组件{keyMode && "（可选）"}
                  {target.repositories.map((r) => (
                    <label className="check" key={r.id}>
                      <input
                        type="checkbox"
                        checked={v.repos.includes(r.id)}
                        onChange={(e) =>
                          change(
                            "repos",
                            e.target.checked
                              ? [...v.repos, r.id]
                              : v.repos.filter((id) => id !== r.id),
                          )
                        }
                      />
                      {r.name}
                    </label>
                  ))}
                </div>
              ) : (
                <label>
                  AutoDev 组件 ID（{keyMode && "可选，"}逗号分隔）
                  <input
                    value={v.repos.join(",")}
                    onChange={(e) =>
                      change(
                        "repos",
                        e.target.value
                          ? e.target.value.split(",").map((x) => x.trim())
                          : [],
                      )
                    }
                  />
                </label>
              )}
            </>
          )}
        </>
      )}
      {k === "auto" && (
        <>
          {input("url", "AutoDev 站点地址", "https://autodev.example.com")}
          {select("authMode", "认证方式", [
            ["key", "任务 API Key"],
            ["account", "账号密码"],
          ])}
          {v.authMode === "key" ? (
            <>
              {input("secret", "AutoDev API Key", saved || "adv_…", "password")}
              <p>
                在 AutoDev「系统设置 → 任务 API
                Key」生成密钥，勾选要接收任务的项目。密钥在服务端加密保存。提交后请在
                AutoDev 审核、推送和部署。
              </p>
            </>
          ) : (
            <>
              {input("username", "账号")}
              {input("secret", "密码", saved, "password")}
              <p>
                使用专用账号登录，凭据在服务端加密。推送和部署受该账号权限限制。
              </p>
            </>
          )}
        </>
      )}
      {k === "provider" && (
        <>
          {input("url", "OpenAI 兼容接口地址", "https://api.example.com/v1")}
          {input("secret", "API Key", saved, "password")}
          <div className="row end">
            <div className="grow">
              {input("model", "默认模型 ID", "选择或手动输入", "text", {
                list: "models",
              })}
            </div>
            <button
              onClick={() =>
                run(async () => {
                  const r = await api("config/models", v);
                  models(r.models);
                  show("获取到 " + r.models.length + " 个模型");
                })
              }
            >
              拉取模型
            </button>
          </div>
          {list.length > 0 &&
            select("model", "可用模型", [["", "请选择模型"], ...list])}
          {select("engine", "调用方式", [
            ["direct", "模型直连"],
            ["dsh", "DSH Agent"],
          ])}
          {v.engine === "dsh" && (
            <p>
              {d.dsh ||
                "尚未设置 LOGSCAN_DSH_BIN。请在服务端配置支持 headless 只读模式的可执行文件。"}
            </p>
          )}
        </>
      )}
      {result && <pre>{result}</pre>}
      <div className="actions">
        {v.id && (
          <button
            className="red"
            onClick={() =>
              del
                ? run(async () => {
                    await api("remove", v);
                    finish("已移除");
                  })
                : confirm(true)
            }
          >
            <Trash2 />
            {del ? "确认移除" : "移除"}
          </button>
        )}
        {["auto", "provider", "source"].includes(k) && (
          <button onClick={probe}>
            <TestTubeDiagonal />
            {k === "source" ? "测试匹配" : "测试连接"}
          </button>
        )}
        <button
          className="primary"
          onClick={() =>
            run(async () => {
              await api("config/save", v);
              finish("配置已保存");
            })
          }
        >
          <Check />
          保存配置
        </button>
      </div>
    </fieldset>
  );
}
export function Scan({ d, item, run, finish, busy }) {
  const [id, set] = useState(item.id || ""),
    [date, day] = useState(""),
    [limit, size] = useState("");
  const targets = d.sources.filter((s) => s.enabled && (!id || s.id === id));
  const [reports, report] = useState([]);
  return (
    <fieldset disabled={busy}>
      <label>
        选择日志源
        <Select
          label="选择日志源"
          options={[
            ["", "全部已启用日志源"],
            ...d.sources
              .filter((s) => s.enabled)
              .map((s) => [s.id, d.map[s.project].name + " / " + s.name]),
          ]}
          value={id}
          onChange={set}
        />
      </label>
      <label>
        按日志日期回查（留空增量读取）
        <input type="date" value={date} onChange={(e) => day(e.target.value)} />
      </label>
      <label>
        单源读取上限（KiB）
        <input
          type="number"
          min="1"
          max="8192"
          placeholder="沿用日志源配置，最高 8192"
          value={limit}
          onChange={(e) => size(e.target.value)}
        />
      </label>
      <p>
        {date
          ? "每个日期独立续读，按日志时间筛选，跳过无日期条目，不影响增量进度。"
          : "从上次已提交的字节续读，新文件从头开始。只记录完整行，遇到上限可继续读取。"}
      </p>
      {targets.some((s) => s.auto || s.triage) && !date && (
        <p>
          部分源已开启 AI 诊断或筛选，将发送脱敏日志。
          {targets.some((s) => s.fix) && "可能自动创建 AutoDev 修复任务。"}
        </p>
      )}
      {reports.map((r, i) => (
        <pre key={i}>{r}</pre>
      ))}
      <div className="actions">
        <button onClick={() => finish("已关闭")}>关闭</button>
        <button
          disabled={!targets.length}
          className="primary"
          onClick={() =>
            run(async () => {
              const out = [];
              for (const t of targets) {
                try {
                  const r = await api("scan", { id: t.id, date, limit });
                  out.push(
                    d.map[t.project].name +
                      " / " +
                      t.name +
                      "　" +
                      r.lines +
                      " 行 · 命中 " +
                      r.hits +
                      " · 新增 " +
                      r.added +
                      " · 诊断 " +
                      r.diagnosed +
                      (r.queued ? " · AI 待筛选 " + r.queued + " 批" : "") +
                      (r.more
                        ? "\n还有未读内容，请继续读取或检查末行换行符"
                        : "") +
                      r.errors.join("\n"),
                  );
                } catch (e) {
                  out.push(t.name + "　" + e.message);
                }
                report([...out]);
              }
            })
          }
        >
          <ScanLine />
          {reports.length ? "继续读取" : "开始读取"}
        </button>
      </div>
    </fieldset>
  );
}
export function Repair({ d, iid, run, busy, finish }) {
  const [remote, load] = useState(null),
    [v, set] = useState({ agent: true, deploy: "", model: "", supplier: "" }),
    [preview, show] = useState(null);
  const source = d.map[d.issues.find((i) => i.id === iid)?.source],
    proj = d.map[source?.project];
  const target = remote?.projects.find((p) => p.id === proj?.remote);
  const update = (data) => {
    set({ ...v, ...data });
    show(null);
  };
  if (
    !d.map.auto ||
    !proj?.remote ||
    (d.map.auto.authMode !== "key" && !source?.repos.length)
  )
    return (
      <p>
        请先在「自动化集成」连接 AutoDev
        并绑定远端项目。账号模式还需在日志源中选择重点组件。
      </p>
    );
  return (
    <fieldset disabled={busy}>
      <p>将在新分支修改代码并开启验证，等待你在 AutoDev 审核并确认推送。</p>
      {!remote ? (
        <button
          onClick={() =>
            run(async () => load(await api("config/probe", d.map.auto)))
          }
        >
          加载修复选项
        </button>
      ) : !target ? (
        <p>无权访问已绑定的项目</p>
      ) : (
        <>
          <pre>
            {target.name} /{" "}
            {!source.repos.length
              ? "全部组件"
              : target.repositories
                  .filter((r) => source.repos.includes(r.id))
                  .map((r) => r.name)
                  .join("、")}
          </pre>
          <label>
            修复供应商
            <Select
              options={[
                ["", "AutoDev 默认供应商"],
                ...options(remote.suppliers),
              ]}
              onChange={(supplier) =>
                update({
                  supplier,
                  model:
                    remote.suppliers.find((s) => s.id === supplier)
                      ?.defaultModel || "",
                })
              }
              value={v.supplier}
            />
          </label>
          <label>
            修复模型
            <input
              placeholder="AutoDev 默认模型"
              value={v.model}
              onChange={(e) => update({ model: e.target.value })}
            />
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={v.agent}
              onChange={(e) => update({ agent: e.target.checked })}
            />
            使用 AutoDev DSH（关闭后直连）
          </label>
          {target.deployment && (
            <label className="check">
              <input
                type="checkbox"
                checked={!!v.deploy}
                onChange={(e) =>
                  update({
                    deploy: e.target.checked ? target.deployment.version : "",
                  })
                }
              />
              审核推送后自动部署到 {target.deployment.name} ·{" "}
              {target.deployment.environment}
            </label>
          )}
          {preview && <pre>{fmt(preview.preview).replaceAll("\\n", "\n")}</pre>}
          <div className="actions">
            {!preview ? (
              <button
                onClick={() =>
                  run(async () =>
                    show(await api("issue/" + iid + "/preview", v)),
                  )
                }
              >
                预览任务
              </button>
            ) : (
              <button
                className="primary"
                onClick={() =>
                  run(async () => {
                    await api("issue/" + iid + "/submit", { ...v, ...preview });
                    finish("已提交到 AutoDev", "tasks");
                  })
                }
              >
                确认提交修复
                <ArrowRight />
              </button>
            )}
          </div>
        </>
      )}
    </fieldset>
  );
}
