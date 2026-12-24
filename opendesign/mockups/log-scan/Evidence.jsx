import React from "react";
import { time } from "./shared";

const messages = {
  "incoming request": "收到请求",
  "request completed": "请求结束",
  "Connection refused": "连接被拒绝",
  "upstream timed out": "上游响应超时",
};
function description(v) {
  const msg = messages[v.message] || v.message;
  return [
    v.service,
    v.operation,
    v.method && v.method + " " + v.route,
    msg,
    v.error && v.error !== v.message && v.error,
    v.status && "HTTP " + v.status,
    v.duration != null && v.duration + " ms",
    v.upstream && "上游 " + v.upstream,
    v.upstreamStatus && "上游 HTTP " + v.upstreamStatus,
    v.deployNo,
  ]
    .filter(Boolean)
    .join(" · ");
}

export default function Evidence({ event: e, sources }) {
  const r = e.request;
  if (!r)
    return (
      <small>
        此样本暂无关联记录。可按原日志日期回查，补充仍在文件中的请求信息。
      </small>
    );
  const fields = [
    [
      "接口",
      r.route ? r.method + " " + r.route : r.status ? "缺少请求入口记录" : null,
    ],
    ["业务操作", r.operation],
    ["状态码", r.status],
    ["响应耗时", r.duration != null && r.duration + " ms"],
    ["请求 ID", r.reqId],
    ["进程", r.pid],
    ["链路 ID", r.trace],
    ["异常类型", r.error],
    ["上游服务", r.upstream],
    ["上游状态码", r.upstreamStatus],
    ["发布编号", r.deployNo],
  ].filter(([, val]) => val);
  return (
    <section className="evidence">
      {fields.length > 0 && (
        <dl>
          {fields.map(([key, val]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>{val}</dd>
            </div>
          ))}
        </dl>
      )}
      {r.estimated && <small>原文无有效时间，使用采集时间。</small>}
      {!r.estimated && r.status >= 400 && r.route && (
        <p className={e.successAfter ? "followup" : ""}>
          {e.successAfter
            ? e.successAfter + " 秒后，同一方法和路径出现成功响应"
            : "后续 2 分钟内暂无同路径成功响应记录"}
        </p>
      )}
      {e.timeline.length > 1 ? (
        <details open={r.status >= 500 || e.timeline.length <= 10}>
          <summary>关联时间线 · {e.timeline.length} 条</summary>
          <small>
            相邻日志和同期记录只提供排查线索，时间接近不能证明因果。
          </small>
          <ol>
            {e.timeline.map((v, i) => (
              <li key={i} data-type={v.relation}>
                <div>
                  <time title={time(v.ts, true)}>
                    {time(v.ts, true).slice(11)}
                    {v.millis != null &&
                      "." + String(v.millis).padStart(3, "0")}
                  </time>{" "}
                  <b>{v.relation}</b>{" "}
                  <small>{sources[v.source]?.name || v.category}</small>
                </div>
                <div>{description(v)}</div>
                <small>
                  {v.file}
                  {v.file !== "systemd" && " @ " + v.offset + " B"}
                </small>
              </li>
            ))}
          </ol>
        </details>
      ) : (
        <small>暂无其他关联记录</small>
      )}
    </section>
  );
}
