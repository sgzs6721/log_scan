import React, { useState } from "react";
import {
  Activity,
  CircleAlert,
  TriangleAlert,
  Layers3,
  ChevronRight,
} from "lucide-react";
import { num, time, Empty } from "./shared";
const palette = [
  "var(--chart-green)",
  "var(--blue)",
  "var(--violet)",
  "var(--chart-warn)",
  "var(--cyan)",
  "var(--rose)",
];
function curve(a, w, h, max) {
  const dx = w / (a.length - 1);
  let y = a.map((v) => h - (h * v) / max);
  return y
    .map((v, i) =>
      i
        ? "C" +
          (i - 0.55) * dx +
          " " +
          y[i - 1] +
          " " +
          (i - 0.45) * dx +
          " " +
          v +
          " " +
          i * dx +
          " " +
          v
        : "M0 " + v,
    )
    .join(" ");
}
function Line({ values, id, color, w = 640, h = 180, max }) {
  const d = curve(values, w, h, max || Math.max(...values, 1) * 1.12);
  return (
    <g>
      <defs>
        <linearGradient id={id} x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".21" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path
        fill={"url(#" + id + ")"}
        d={d + " L" + w + " " + h + " L0 " + h + "Z"}
      />
      <path
        fill="none"
        vectorEffect="non-scaling-stroke"
        strokeWidth="2"
        strokeLinejoin="round"
        stroke={color}
        d={d}
      />
    </g>
  );
}
export default function Charts({ d, choose, filter }) {
  const [hover, setHover] = useState(null),
    [hidden, hide] = useState("");
  const series = ["ERROR", "WARN"].map((level) => {
    const a = Array(48).fill(0);
    d.counts.forEach((v) => {
      if (v.level === level) a[v.bucket] = v.n;
    });
    return a;
  });
  const total = series[0].map((n, i) => n + series[1][i]);
  const sum = (a) => a.reduce((x, y) => x + y, 0);
  const pending = d.issues.filter((i) => i.status === "待处理");
  const open = total.map((_, i) =>
    sum(d.counts.filter((p) => p.bucket === i).map((p) => p.pending)),
  );
  const max = Math.ceil(Math.max(...series.flat(), 4) / 4) * 4;
  const label = (k) =>
    time(d.start + ((d.end - d.start) * k) / 48).slice(
      ...(d.end - d.start > 86400 ? [0, 5] : [6, 11]),
    );
  const groups = d.projects
    .map((p) => ({
      ...p,
      n: sum(
        d.issues
          .filter((v) => d.map[v.source].project === p.id)
          .map((v) => v.count),
      ),
    }))
    .filter((p) => p.n)
    .sort((a, b) => b.n - a.n);
  const ring =
    groups.length > 6
      ? [
          ...groups.slice(0, 5),
          { id: "", name: "其他项目", n: sum(groups.slice(5).map((p) => p.n)) },
        ]
      : groups;
  let angle = 0;
  return (
    <>
      <div className="metrics">
        {[
          [Activity, "异常日志", num(sum(total)), palette[0], total, ""],
          [
            CircleAlert,
            "错误日志",
            num(sum(series[0])),
            "var(--chart-error)",
            series[0],
            "ERROR",
          ],
          [
            TriangleAlert,
            "警告日志",
            num(sum(series[1])),
            palette[3],
            series[1],
            "WARN",
          ],
          [Layers3, "待处理问题", pending.length, palette[1], open, "待处理"],
        ].map(([Icon, name, count, color, arr, key], i) => (
          <button
            className="metric panel"
            key={name}
            style={{ "--color": color }}
            onClick={() => filter(key)}
          >
            <span>
              <Icon size={17} />
              {name}
            </span>
            <strong>{count}</strong>
            <svg
              viewBox="0 0 100 40"
              aria-hidden="true"
              preserveAspectRatio="none"
            >
              <Line
                values={arr
                  .filter((_, i) => i % 2 === 0)
                  .map((v, i) => v + arr[i * 2 + 1])}
                w={100}
                h={40}
                id={"mini" + i}
                color={color}
              />
            </svg>
          </button>
        ))}
      </div>
      <div className="charts">
        <section className="panel">
          <div className="heading">
            <h2>异常趋势</h2>
            <div className="legend">
              {["ERROR", "WARN"].map((k, i) => (
                <button
                  key={k}
                  aria-pressed={hidden !== k}
                  onClick={() => hide(hidden === k ? "" : k)}
                  className={"plain " + (hidden === k ? "off" : "")}
                >
                  <i
                    style={{
                      background: i ? palette[3] : "var(--chart-error)",
                    }}
                  />
                  {i ? "警告" : "错误"}
                </button>
              ))}
            </div>
          </div>
          <div
            className="trend"
            tabIndex={0}
            role="slider"
            aria-label="异常趋势，左右键查看"
            aria-valuemin={1}
            aria-valuemax={48}
            aria-valuenow={(hover ?? 47) + 1}
            aria-valuetext={
              label(hover ?? 47) +
              " 错误 " +
              series[0][hover ?? 47] +
              " 警告 " +
              series[1][hover ?? 47]
            }
            onFocus={() => setHover(47)}
            onBlur={() => setHover(null)}
            onKeyDown={(e) => {
              if (e.key.startsWith("Arrow")) {
                e.preventDefault();
                setHover(
                  Math.min(
                    47,
                    Math.max(
                      0,
                      (hover ?? 47) + (e.key === "ArrowLeft" ? -1 : 1),
                    ),
                  ),
                );
              }
            }}
            onPointerMove={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              setHover(
                Math.min(
                  47,
                  Math.max(0, Math.round(((e.clientX - r.x) * 47) / r.width)),
                ),
              );
            }}
            onPointerLeave={() => setHover(null)}
          >
            {[0, 1, 2, 3, 4].map((n) => (
              <div
                className="gridline"
                style={{ bottom: n * 25 + "%" }}
                key={n}
              >
                <span>{num((max * n) / 4)}</span>
              </div>
            ))}
            <svg viewBox="0 0 640 180" preserveAspectRatio="none">
              {hidden !== "WARN" && (
                <Line
                  values={series[1]}
                  max={max}
                  color={palette[3]}
                  id="warn"
                />
              )}
              {hidden !== "ERROR" && (
                <Line
                  values={series[0]}
                  max={max}
                  color="var(--chart-error)"
                  id="error"
                />
              )}
            </svg>
            {hover !== null && (
              <div
                className="pointer"
                style={{ left: (hover / 47) * 100 + "%" }}
              >
                <div style={hover > 26 ? { right: 8 } : { left: 8 }}>
                  {label(hover)} – {label(hover + 1)}
                  <br />
                  错误 {series[0][hover]} · 警告 {series[1][hover]}
                </div>
              </div>
            )}
            <div className="ticks">
              {[0, 8, 16, 24, 32, 40, 48].map((k) => (
                <span key={k}>{label(k)}</span>
              ))}
            </div>
          </div>
        </section>
        <section className="panel">
          <div className="heading">
            <h2>项目异常分布</h2>
            {d.admin && (
              <button
                className="plain"
                aria-label="项目管理"
                onClick={() => choose(null)}
              >
                <ChevronRight size={18} />
              </button>
            )}
          </div>
          {ring.length ? (
            <div className="distribution">
              <div className="ring">
                <svg viewBox="0 0 140 140" aria-hidden="true">
                  {ring.map((p, i) => {
                    const n = (p.n / sum(total)) * 100,
                      offset = angle;
                    angle += n;
                    return (
                      <circle
                        key={p.id}
                        cx="70"
                        cy="70"
                        r="59"
                        fill="none"
                        stroke={palette[i]}
                        strokeWidth="15"
                        pathLength="100"
                        strokeDasharray={
                          Math.max(0.1, n - (ring.length === 1 ? 0 : 0.85)) +
                          " 100"
                        }
                        strokeDashoffset={-offset}
                        transform="rotate(-90 70 70)"
                      />
                    );
                  })}
                </svg>
                <strong>
                  {num(sum(total))}
                  <small>异常总数</small>
                </strong>
              </div>
              <div>
                {ring.map((p, i) => (
                  <button
                    key={p.id}
                    className="plain"
                    onClick={() => choose(p.id)}
                  >
                    <i style={{ background: palette[i] }} />
                    <span>{p.name}</span>
                    <b>{num(p.n)}</b>
                    <small>{Math.round((p.n / sum(total)) * 100)}%</small>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <Empty>暂无异常</Empty>
          )}
        </section>
      </div>
    </>
  );
}
