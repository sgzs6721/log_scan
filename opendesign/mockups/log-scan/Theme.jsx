import React, { useEffect, useLayoutEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { api } from "./shared";

const storageKey = "logscan.lastTheme";
const choices = [
  ["light", "浅色", Sun],
  ["dark", "深色", Moon],
];

function cachedTheme() {
  try {
    return localStorage.getItem(storageKey) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

// Only the pre-login screen uses the browser cache. A session always wins.
document.documentElement.dataset.theme = cachedTheme();

export function useTheme(user) {
  const [theme, select] = useState(cachedTheme);
  const [busy, wait] = useState(false);
  const [error, warn] = useState("");
  useLayoutEffect(() => {
    if (user) select(user.theme);
    warn("");
  }, [user?.username, user?.theme]);
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    document.querySelector('meta[name="theme-color"]').content =
      getComputedStyle(root).getPropertyValue("--bg").trim();
    if (!busy) {
      try {
        localStorage.setItem(storageKey, theme);
      } catch {
        /* Server preference still works. */
      }
    }
  }, [theme, busy]);
  useEffect(() => {
    function sync(e) {
      if (
        e.key === storageKey &&
        !busy &&
        ["dark", "light"].includes(e.newValue)
      )
        select(e.newValue);
    }
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, [busy]);

  useEffect(() => {
    if (!error) return;
    const timer = setTimeout(() => warn(""), 5000);
    return () => clearTimeout(timer);
  }, [error]);

  async function change(next) {
    if (busy || next === theme) return;
    warn("");
    select(next);
    if (!user) return;
    wait(true);
    try {
      await api("auth/theme", { theme: next });
    } catch {
      select(theme);
      warn("主题保存失败，已恢复原来的配色，请重试");
    } finally {
      wait(false);
    }
  }

  return (
    <div
      className="themeSwitch"
      role="group"
      aria-label="界面主题"
      aria-busy={busy}
    >
      {choices.map(([value, label, Icon]) => (
        <button
          type="button"
          key={value}
          title={label + "模式"}
          aria-label={label + "模式"}
          aria-pressed={theme === value}
          aria-disabled={busy}
          onClick={() => change(value)}
        >
          <Icon aria-hidden="true" />
          <span>{label}</span>
        </button>
      ))}
      {error && (
        <div className="themeError" role="alert">
          {error}
        </div>
      )}
    </div>
  );
}
