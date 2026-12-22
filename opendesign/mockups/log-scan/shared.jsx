import React, { useEffect, useRef } from "react";
import { ChevronDown, X, Inbox, LoaderCircle } from "lucide-react";
export const num = (n) => n.toLocaleString("en-US");
export const time = (ts, full = false) =>
  new Date(ts * 1000).toLocaleString("sv-SE").slice(full ? 0 : 5);
export const statuses = ["待处理", "处理中", "已解决", "已忽略"];
export async function api(path, data) {
  const response = await fetch("/api/" + path, {
    method: data ? "POST" : "GET",
    headers: { "X-LogScan": "1", "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (response.status === 401 && path !== "auth/login")
    window.dispatchEvent(new Event("sessionExpired"));
  const result = await response.json();
  if (!response.ok) throw Error(result.error || "请求失败，请检查参数");
  return result;
}
export function Select({ value, onChange, options, label, icon: Icon }) {
  return (
    <div className={"select " + (Icon ? "hasicon" : "")}>
      {Icon && <Icon size={16} />}
      <select
        aria-label={label}
        value={value ?? ""}
        onChange={(e) => onChange(e.target.value)}
      >
        {options.map((v) => {
          const [key, name] = Array.isArray(v) ? v : [v, v];
          return (
            <option key={key} value={key}>
              {name}
            </option>
          );
        })}
      </select>
      <ChevronDown size={14} />
    </div>
  );
}
export function Dialog({ title, children, close, busy, error, wide }) {
  const ref = useRef();
  useEffect(() => {
    const el = ref.current;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      aria-label={title}
      className={wide ? "wide" : ""}
      ref={ref}
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) close();
      }}
      onClick={(e) => {
        if (e.target === ref.current && !busy) close();
      }}
    >
      <div className="dialog">
        <div className="heading">
          <h2>{title}</h2>
          <button
            className="plain"
            aria-label="关闭"
            disabled={busy}
            onClick={close}
          >
            <X />
          </button>
        </div>
        {busy && (
          <div className="message" role="status">
            <LoaderCircle className="spin" />
            正在处理，请稍候…
          </div>
        )}
        {error && (
          <div className="message red" role="alert">
            {error}
          </div>
        )}
        <div className="body">{children}</div>
      </div>
    </dialog>
  );
}
export function Empty({ children }) {
  return (
    <div className="empty">
      <Inbox size={30} />
      {children}
    </div>
  );
}
export function Badge({ status }) {
  return (
    <span className={"badge s" + statuses.indexOf(status)}>
      <i />
      {status}
    </span>
  );
}
export const options = (list) => list.map((v) => [v.id, v.name]);
export const fmt = (s) => JSON.stringify(s, null, 2);
