import React, { useEffect, useState } from "react";
import {
  Eye,
  EyeOff,
  KeyRound,
  LogOut,
  Search,
  ShieldCheck,
  UserRound,
  UserPlus,
} from "lucide-react";
import { useTheme } from "./Theme";
import { api, Dialog, Empty, time } from "./shared";

export function Brand() {
  return (
    <div className="logo">
      <svg
        width="34"
        height="34"
        viewBox="0 0 36 36"
        fill="none"
        aria-hidden="true"
      >
        <path
          d="M4 11V7Q4 4 7 4H14M22 4H29Q32 4 32 7V11M4 25V29Q4 32 7 32H14M22 32H29Q32 32 32 29V25M2 18H10L14 11L20 25L24 18H34"
          stroke="currentColor"
          strokeWidth="3.2"
          strokeLinejoin="round"
          strokeLinecap="round"
        />
      </svg>
      <span>LogScan</span>
    </div>
  );
}

function Password({ name, label, current }) {
  const [visible, show] = useState(false);
  return (
    <div>
      <label htmlFor={name}>{label}</label>
      <div className="secretField">
        <input
          id={name}
          name={name}
          type={visible ? "text" : "password"}
          required
          minLength={current ? 1 : 8}
          maxLength={128}
          autoComplete={current ? "current-password" : "new-password"}
        />
        <button
          type="button"
          className="plain"
          onClick={() => show(!visible)}
          aria-label={(visible ? "隐藏" : "显示") + label}
        >
          {visible ? <EyeOff /> : <Eye />}
        </button>
      </div>
    </div>
  );
}

const actions = {
  login: ["登录", "auth/login"],
  change: ["修改密码", "auth/password"],
  create: ["新增用户", "users"],
  reset: ["重置密码", "users/reset"],
  disable: ["停用用户", "users/status"],
  enable: ["启用用户", "users/status"],
};

function AccountForm({ action, user, done, cancel, popup }) {
  const [error, warn] = useState(""),
    [busy, wait] = useState(false);
  const [title, path] = actions[action];
  const login = action === "login",
    change = action === "change",
    create = action === "create";
  const status = ["enable", "disable"].includes(action);
  async function submit(e) {
    e.preventDefault();
    if (busy) return;
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    if (!status && !login && fields.password !== fields.confirm) {
      warn("两次输入的密码不一致");
      return;
    }
    delete fields.confirm;
    if (status) fields.enabled = !user.enabled;
    if (!login && !create) fields.username = user.username;
    wait(true);
    warn("");
    try {
      const result = await api(path, fields);
      done(result, title);
    } catch (err) {
      warn(err.message);
    } finally {
      wait(false);
    }
  }
  const body = (
    <form onSubmit={submit} className="accountForm">
      <fieldset disabled={busy}>
        {login || create ? (
          <label>
            用户名
            <input
              name="username"
              autoComplete="username"
              required
              maxLength={32}
              autoCapitalize="none"
              spellCheck={false}
              placeholder={
                create ? "3 至 32 位字母、数字或 . _ -" : "请输入用户名"
              }
            />
          </label>
        ) : (
          <div className="row">
            <UserRound size={17} />
            <b>{user.username}</b>
          </div>
        )}
        {status ? (
          <p>
            {user.enabled
              ? "停用后该用户将立即退出，保留历史记录。可随时重新启用。"
              : "启用后该用户可以重新登录。"}
          </p>
        ) : (
          <>
            {change && (
              <Password name="currentPassword" label="当前密码" current />
            )}
            <Password
              name="password"
              label={login ? "密码" : change ? "新密码" : "初始密码"}
              current={login}
            />
            {!login && (
              <>
                <Password
                  name="confirm"
                  label={change ? "确认新密码" : "确认初始密码"}
                />
                <small>
                  密码需为 8 至 128 个字符。
                  {change
                    ? "保存后所有设备都需要重新登录。"
                    : create
                      ? "将创建普通用户，可查看所有项目的异常和读取记录，首次登录须修改密码。"
                      : "所有设备将退出，下次登录须修改密码。"}
                </small>
              </>
            )}
          </>
        )}
        {error && (
          <div className="message red" role="alert">
            {error}
          </div>
        )}
        <div className="row">
          {popup && (
            <button type="button" onClick={cancel}>
              取消
            </button>
          )}
          <button
            type="submit"
            className={
              (action === "disable" ? "danger" : "primary") +
              (popup ? "" : " grow")
            }
          >
            {busy ? "提交中…" : change ? "保存新密码" : title}
          </button>
        </div>
      </fieldset>
    </form>
  );
  return popup ? (
    <Dialog title={title} close={cancel} busy={busy}>
      {body}
    </Dialog>
  ) : (
    body
  );
}

function clearWorkspacePage() {
  if (location.hash)
    history.replaceState(history.state, "", location.pathname + location.search);
}

export function Session({ children }) {
  const [session, set] = useState(null),
    [message, note] = useState("");
  const user = session?.user;
  function expire() {
    set({ user: null, ready: true });
    note("登录已失效，请重新登录");
    clearWorkspacePage();
  }
  useEffect(() => {
    const sync = (e) => {
      if (e.key === "accountChanged") location.reload();
    };
    window.addEventListener("sessionExpired", expire);
    window.addEventListener("storage", sync);
    api("auth/session")
      .then((current) => {
        if (!current.user) clearWorkspacePage();
        set(current);
      })
      .catch(() => note("暂时无法连接服务，请刷新重试"));
    return () => {
      window.removeEventListener("sessionExpired", expire);
      window.removeEventListener("storage", sync);
    };
  }, []);
  useEffect(() => {
    if (!user) return;
    let active = true,
      checking = false;
    async function check() {
      if (document.hidden || checking) return;
      checking = true;
      try {
        const current = await api("auth/session");
        if (active && current.user === null) expire();
      } catch {
        // A network failure alone does not mean the session expired.
      } finally {
        checking = false;
      }
    }
    window.addEventListener("focus", check);
    window.addEventListener("pageshow", check);
    document.addEventListener("visibilitychange", check);
    // The workspace already polls protected data; first-login password change does not.
    const timer = user.mustChange ? setInterval(check, 30000) : null;
    return () => {
      active = false;
      window.removeEventListener("focus", check);
      window.removeEventListener("pageshow", check);
      document.removeEventListener("visibilitychange", check);
      clearInterval(timer);
    };
  }, [user]);
  function update(user, text = "") {
    localStorage.setItem("accountChanged", String(Date.now()));
    set({ user, ready: true });
    note(text);
  }
  async function logout() {
    try {
      await api("auth/logout", {});
      update(null);
    } catch (e) {
      note(e.message);
    }
  }
  const themeSwitch = useTheme(user);
  const changed = () => update(null, "密码已修改，请用新密码登录");
  if (user && !user.mustChange)
    return children({
      user,
      logout,
      changed,
      logoutError: message,
      themeSwitch,
    });
  return (
    <div className="loginShell">
      {themeSwitch}
      <section className="panel loginCard">
        <Brand />
        <h1>{user ? "首次登录，请修改密码" : "登录日志分析平台"}</h1>
        {message && (
          <div className="message" role="status">
            {message}
          </div>
        )}
        {!session ? (
          !message && <small>正在检查登录状态…</small>
        ) : !session.ready ? (
          <p>管理员尚未初始化，请联系服务管理员完成首次设置。</p>
        ) : user ? (
          <>
            <AccountForm
              key="change"
              action="change"
              user={user}
              done={changed}
            />
            <button className="plain" onClick={logout}>
              退出登录
            </button>
          </>
        ) : (
          <AccountForm
            key="login"
            action="login"
            done={(result) => update(result.user)}
          />
        )}
      </section>
    </div>
  );
}

export function Accounts({ user, logout, changed, revision }) {
  const [users, set] = useState(null),
    [error, warn] = useState(""),
    [q, search] = useState("");
  const [modal, show] = useState(null),
    [notice, note] = useState(""),
    [version, refresh] = useState(0);
  useEffect(() => {
    if (!user.admin) return;
    let active = true;
    api("users")
      .then((list) => {
        if (active) {
          set(list);
          warn("");
        }
      })
      .catch((e) => {
        if (active) warn(e.message);
      });
    return () => {
      active = false;
    };
  }, [user.admin, version, revision]);
  function open(action, target = user) {
    note("");
    show({ action, user: target });
  }
  function done(_, title) {
    if (modal.action === "change") return changed();
    show(null);
    note(title + "成功");
    refresh((n) => n + 1);
  }
  const list = users?.filter((u) =>
    u.username.includes(q.trim().toLowerCase()),
  );
  return (
    <>
      <section className="panel profile">
        <div className="avatar">
          {user.admin ? <ShieldCheck /> : <UserRound />}
        </div>
        <div className="grow">
          <h2>
            {user.username}
            <small>{user.admin ? "管理员" : "普通用户"}</small>
          </h2>
          <small>
            {user.admin
              ? "可管理全部资源、系统配置和用户"
              : "可查看所有项目的监控、异常详情和读取记录"}
          </small>
        </div>
        <div className="row">
          <button onClick={() => open("change")}>
            <KeyRound />
            修改密码
          </button>
          <button onClick={logout}>
            <LogOut />
            退出登录
          </button>
        </div>
      </section>
      {user.admin && (
        <section className="panel members">
          <div className="heading">
            <h2>
              用户列表<small>{users && "共 " + users.length + " 人"}</small>
            </h2>
            <div className="grow" />
            <label className="search">
              <Search size={16} />
              <input
                value={q}
                onChange={(e) => search(e.target.value)}
                placeholder="搜索用户名"
                aria-label="搜索用户名"
              />
            </label>
            <button className="primary" onClick={() => open("create")}>
              <UserPlus />
              新增用户
            </button>
          </div>
          {error && (
            <div className="message red" role="alert">
              {error}
            </div>
          )}
          {notice && (
            <div className="message" role="status">
              {notice}
            </div>
          )}
          {!list ? (
            !error && <Empty>正在加载用户…</Empty>
          ) : !list.length ? (
            <Empty>没有匹配的用户</Empty>
          ) : (
            <div className="table">
              <table>
                <thead>
                  <tr>
                    {["用户名", "角色", "状态", "最近登录", "操作"].map((h) => (
                      <th key={h}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {list.map((u) => (
                    <tr key={u.username}>
                      <td>
                        <b>{u.username}</b>
                        {u.admin && <span className="self">我</span>}
                      </td>
                      <td>{u.admin ? "管理员" : "普通用户"}</td>
                      <td>
                        <span
                          className={
                            "badge " +
                            (!u.enabled
                              ? "muted"
                              : u.mustChange
                                ? "gold"
                                : "green")
                          }
                        >
                          <i />
                          {!u.enabled
                            ? "已停用"
                            : u.mustChange
                              ? "待改密"
                              : "正常"}
                        </span>
                      </td>
                      <td className="muted">
                        {u.lastLogin ? time(u.lastLogin, true) : "从未登录"}
                      </td>
                      <td>
                        {u.admin ? (
                          <span className="muted">内置账号</span>
                        ) : (
                          <div className="row">
                            <button
                              className="plain green"
                              onClick={() => open("reset", u)}
                            >
                              重置密码
                            </button>
                            <button
                              className={
                                "plain " + (u.enabled ? "red" : "green")
                              }
                              onClick={() =>
                                open(u.enabled ? "disable" : "enable", u)
                              }
                            >
                              {u.enabled ? "停用" : "启用"}
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
      {modal && (
        <AccountForm popup {...modal} done={done} cancel={() => show(null)} />
      )}
    </>
  );
}
