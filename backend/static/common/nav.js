/**
 * PromptGuard AI — Shared Global Navigation, Theme, and i18n Controller
 *
 * Implements:
 * - Dark / Light mode toggle with prefers-color-scheme default & localStorage.
 * - Bilingual en/bn switcher with persistent preference.
 * - Reactive user session state detection in navigation header.
 * - Strictly ZERO .innerHTML — exclusively DOM API.
 */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Initialize Theme
  const savedTheme = localStorage.getItem("pg_theme");
  const prefersLight = window.matchMedia("(prefers-color-scheme: light)").matches;
  const initialTheme = savedTheme || (prefersLight ? "light" : "dark");
  document.documentElement.setAttribute("data-theme", initialTheme);

  const themeBtn = document.getElementById("pgThemeToggleBtn");
  if (themeBtn) {
    updateThemeButton(themeBtn, initialTheme);
    themeBtn.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      const next = current === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("pg_theme", next);
      localStorage.setItem("promptguard_theme", next);
      updateThemeButton(themeBtn, next);
      window.dispatchEvent(new CustomEvent("pg-theme-change", { detail: { theme: next } }));
    });
  }

  // 2. Initialize Language
  const savedLang = localStorage.getItem("pg_lang") || "en";
  if (window.PromptGuardI18n && typeof window.PromptGuardI18n.setLang === "function") {
    window.PromptGuardI18n.setLang(savedLang);
  } else if (typeof applyTranslations === "function") {
    applyTranslations(savedLang);
  }

  const langBtn = document.getElementById("pgLangToggleBtn");
  if (langBtn) {
    updateLangButton(langBtn, savedLang);
    langBtn.addEventListener("click", () => {
      const current = document.documentElement.lang || "en";
      const next = current === "en" ? "bn" : "en";
      if (window.PromptGuardI18n && typeof window.PromptGuardI18n.setLang === "function") {
        window.PromptGuardI18n.setLang(next);
      } else {
        localStorage.setItem("pg_lang", next);
        if (typeof applyTranslations === "function") applyTranslations(next);
      }
      updateLangButton(langBtn, next);
    });
  }

  // 3. Highlight Active Navigation Link
  highlightActiveNavLink();

  // 4. User Session State in Navigation Header
  checkNavSession();
});

function updateThemeButton(btn, theme) {
  btn.textContent = theme === "dark" ? "☀️" : "🌙";
  btn.setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
}

function updateLangButton(btn, lang) {
  btn.textContent = lang === "bn" ? "EN" : "বাং";
  btn.setAttribute("aria-label", lang === "bn" ? "Switch to English" : "বাংলা ভাষায় পরিবর্তন করুন");
}

function highlightActiveNavLink() {
  const currentPath = window.location.pathname;
  document.querySelectorAll(".pg-nav-link").forEach((link) => {
    const href = link.getAttribute("href");
    if (!href) return;
    if (href === currentPath) {
      link.classList.add("active");
    } else if (href !== "/" && currentPath.startsWith(href)) {
      link.classList.add("active");
    } else {
      link.classList.remove("active");
    }
  });
}

function checkNavSession() {
  const userContainer = document.getElementById("pgNavUserArea");
  if (!userContainer) return;

  fetch("/api/auth/me", {
    method: "GET",
    headers: { Accept: "application/json" },
    credentials: "include",
  })
    .then((res) => {
      if (res.ok) return res.json();
      return null;
    })
    .then((userData) => {
      userContainer.replaceChildren();

      if (userData && (userData.user || userData.id)) {
        // Authenticated user state
        const user = userData.user || userData;
        const displayName = user.full_name || (user.email ? user.email.split("@")[0] : "Account");
        const handle = user.username ? `@${user.username}` : "";

        const userBadge = document.createElement("a");
        userBadge.href = "/dashboard/settings";
        userBadge.className = "pg-nav-user-badge";
        userBadge.title = user.email || displayName;

        const avatarSrc = user.avatar_url || user.avatar_data;
        if (avatarSrc) {
          const avatarImg = document.createElement("img");
          avatarImg.src = avatarSrc;
          avatarImg.alt = displayName;
          avatarImg.className = "pg-nav-avatar-img";
          avatarImg.onerror = () => {
            avatarImg.style.display = "none";
          };
          userBadge.appendChild(avatarImg);
        } else {
          const dot = document.createElement("span");
          dot.className = "pg-pulse-dot";
          dot.setAttribute("aria-hidden", "true");
          userBadge.appendChild(dot);
        }

        const nameSpan = document.createElement("span");
        nameSpan.textContent = handle || displayName;
        userBadge.appendChild(nameSpan);

        const logoutBtn = document.createElement("button");
        logoutBtn.className = "pg-btn pg-btn-secondary pg-btn-sm";
        logoutBtn.setAttribute("data-i18n", "nav_signout");
        logoutBtn.textContent = typeof t === "function" ? t("nav_signout") : "Sign Out";
        logoutBtn.addEventListener("click", async () => {
          let csrf = "";
          try {
            const csrfRes = await fetch("/api/auth/csrf");
            if (csrfRes.ok) {
              const cdata = await csrfRes.json();
              csrf = cdata.csrf_token;
            }
          } catch (e) {}
          await fetch("/api/auth/logout", {
            method: "POST",
            headers: csrf ? { "X-CSRF-Token": csrf } : {},
            credentials: "include",
          }).catch(() => {});
          window.location.href = "/auth/login";
        });

        userContainer.appendChild(userBadge);
        userContainer.appendChild(logoutBtn);
      } else {
        // Unauthenticated visitor state
        const signinLink = document.createElement("a");
        signinLink.href = "/auth/login";
        signinLink.className = "pg-nav-link";
        signinLink.setAttribute("data-i18n", "nav_signin");
        signinLink.textContent = typeof t === "function" ? t("nav_signin") : "Sign In";

        const registerLink = document.createElement("a");
        registerLink.href = "/auth/register";
        registerLink.className = "pg-btn pg-btn-primary pg-btn-sm";
        registerLink.setAttribute("data-i18n", "nav_register");
        registerLink.textContent = typeof t === "function" ? t("nav_register") : "Create Account";

        userContainer.appendChild(signinLink);
        userContainer.appendChild(registerLink);
      }
    })
    .catch(() => {});
}
