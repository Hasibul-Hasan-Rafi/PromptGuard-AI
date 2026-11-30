/**
 * PromptGuard-AI Enterprise Authentication Client
 * Phase 2 & Phase 6 Recovery — Strict CSP & DOM-Only Compliant
 */
"use strict";

(function () {
  // ── Cookie Utilities ────────────────────────────────────────────────────────
  function getCookie(name) {
    const nameEQ = name + "=";
    const ca = document.cookie.split(";");
    for (let i = 0; i < ca.length; i++) {
      let c = ca[i];
      while (c.charAt(0) === " ") c = c.substring(1, c.length);
      if (c.indexOf(nameEQ) === 0) return decodeURIComponent(c.substring(nameEQ.length, c.length));
    }
    return null;
  }

  function getCsrfToken() {
    return getCookie("pg_csrf") || "";
  }

  // ── Alert Banner Utility ────────────────────────────────────────────────────
  function showAlert(containerId, type, message) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.className = "alert alert-" + type + " show";
    el.textContent = message;
    el.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function hideAlert(containerId) {
    const el = document.getElementById(containerId);
    if (el) {
      el.className = "alert";
      el.textContent = "";
    }
  }

  // ── Unified API Error Formatter (Zero [object Object]) ───────────────────────
  function formatApiError(data, fallback) {
    fallback = fallback || "An unexpected error occurred.";
    if (!data) return fallback;
    if (typeof data === "string") return data;
    const d = data.detail !== undefined ? data.detail : data;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) {
      const msgs = d
        .map((item) => {
          if (typeof item === "string") return item;
          return (item && (item.msg || item.message || item.error)) || JSON.stringify(item);
        })
        .filter(Boolean);
      return msgs.length ? msgs.join("; ") : fallback;
    }
    if (d && typeof d === "object") {
      return d.error || d.message || d.detail || d.msg || fallback;
    }
    return data.message || data.error || fallback;
  }

  // ── Dev Mailer 1-Click Verification / Sign-In Banner ────────────────────────
  function showDevInboxBanner(containerId, email, actionType) {
    if (!containerId || !email) return;
    const targetEl = document.getElementById(containerId);
    if (!targetEl) return;

    fetch("/api/auth/dev/inbox?to=" + encodeURIComponent(email), {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "same-origin",
    })
      .then((res) => {
        if (!res.ok) return null;
        return res.json();
      })
      .then((data) => {
        if (!data || !data.has_mail || !data.latest || !data.latest.url) return;

        const banner = document.createElement("div");
        banner.className = "dev-inbox-banner";

        const header = document.createElement("div");
        header.className = "dev-inbox-header";
        const icon = document.createElement("span");
        icon.textContent = "⚡";
        const title = document.createElement("span");
        let actionLabel = "Verification";
        if (actionType === "magic") actionLabel = "Sign-In";
        else if (actionType === "reset") actionLabel = "Password Reset";
        title.textContent = "Local Dev Mailer Active — 1-Click " + actionLabel;
        header.appendChild(icon);
        header.appendChild(title);
        banner.appendChild(header);

        const sub = document.createElement("div");
        sub.style.fontSize = "0.82rem";
        sub.style.color = "var(--text-secondary)";
        sub.textContent = "Recipient: " + (data.latest.to || email) + " • " + (data.latest.subject || "Security Notice");
        banner.appendChild(sub);

        const btn = document.createElement("a");
        btn.className = "dev-inbox-btn";
        btn.href = data.latest.url;
        if (actionType === "magic") {
          btn.textContent = "👉 Complete Sign-In Now";
        } else if (actionType === "reset") {
          btn.textContent = "👉 Open Password Reset Link";
        } else {
          btn.textContent = "👉 Open Link & Verify Account";
        }
        banner.appendChild(btn);

        if (actionType === "verify") {
          const quickBtn = document.createElement("button");
          quickBtn.className = "dev-inbox-btn";
          quickBtn.type = "button";
          quickBtn.textContent = "⚡ Instant Activate (1-Click)";
          quickBtn.style.marginLeft = "0.4rem";
          quickBtn.addEventListener("click", () => {
            quickBtn.disabled = true;
            quickBtn.textContent = "Activating...";
            fetch("/api/auth/dev/verify-local", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ email: email }),
            })
              .then((r) => r.json())
              .then((res) => {
                const alertEl = containerId.includes("register") ? "register-alert" : "login-alert";
                showAlert(alertEl, "success", res.message || "Account verified! You can now sign in.");
                banner.remove();
              })
              .catch((err) => {
                quickBtn.disabled = false;
                quickBtn.textContent = "⚡ Instant Activate (1-Click)";
                showAlert("register-alert", "error", "Activation failed: " + err.message);
              });
          });
          banner.appendChild(quickBtn);
        }

        targetEl.replaceChildren(banner);
      })
      .catch(() => {
        // Dev mailer unavailable or in production mode - ignore silently
      });
  }

  // ── Password Visibility Toggles ─────────────────────────────────────────────
  function renderEyeIcon(btn, isVisible) {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");

    if (isVisible) {
      // Eye with slash (when text is visible, clicking will hide)
      const p1 = document.createElementNS(svgNS, "path");
      p1.setAttribute("d", "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24");
      const line = document.createElementNS(svgNS, "line");
      line.setAttribute("x1", "1");
      line.setAttribute("y1", "1");
      line.setAttribute("x2", "23");
      line.setAttribute("y2", "23");
      svg.appendChild(p1);
      svg.appendChild(line);
    } else {
      // Normal eye (when password is hidden, clicking will show)
      const p1 = document.createElementNS(svgNS, "path");
      p1.setAttribute("d", "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z");
      const c1 = document.createElementNS(svgNS, "circle");
      c1.setAttribute("cx", "12");
      c1.setAttribute("cy", "12");
      c1.setAttribute("r", "3");
      svg.appendChild(p1);
      svg.appendChild(c1);
    }
    btn.replaceChildren(svg);
  }

  function initPasswordToggles() {
    const toggleBtns = document.querySelectorAll(".password-toggle-btn");
    toggleBtns.forEach((btn) => {
      // Initialize icon
      renderEyeIcon(btn, false);

      btn.addEventListener("click", () => {
        let input = null;
        const targetId = btn.getAttribute("data-target");
        if (targetId) {
          input = document.getElementById(targetId);
        }
        if (!input) {
          const wrap = btn.closest(".password-input-wrap");
          if (wrap) input = wrap.querySelector("input");
        }
        if (!input) return;

        const isCurrentlyPassword = input.type === "password";
        input.type = isCurrentlyPassword ? "text" : "password";
        btn.setAttribute("aria-label", isCurrentlyPassword ? "Hide password" : "Show password");
        renderEyeIcon(btn, isCurrentlyPassword);
        input.focus();
      });
    });
  }

  // ── Password 4-Rule Checklist ───────────────────────────────────────────────
  function initPasswordChecklist() {
    const input = document.getElementById("register-password");
    const checklist = document.getElementById("register-checklist");
    if (!input || !checklist) return;

    const ruleLen = document.getElementById("rule-length");
    const ruleUpper = document.getElementById("rule-upper");
    const ruleNum = document.getElementById("rule-number");
    const ruleSpec = document.getElementById("rule-special");

    function updateRule(el, isValid) {
      if (!el) return;
      const icon = el.querySelector(".chk-icon");
      if (isValid) {
        el.classList.add("valid");
        if (icon) icon.textContent = "✓";
      } else {
        el.classList.remove("valid");
        if (icon) icon.textContent = "○";
      }
    }

    input.addEventListener("input", () => {
      const val = input.value || "";
      updateRule(ruleLen, val.length >= 8);
      updateRule(ruleUpper, /[A-Z]/.test(val));
      updateRule(ruleNum, /[0-9]/.test(val));
      updateRule(ruleSpec, /[^A-Za-z0-9]/.test(val));
    });
  }

  // ── Google OAuth Initialization ─────────────────────────────────────────────
  function initGoogleOAuth() {
    const googleBtn = document.getElementById("google-signin-btn");
    if (!googleBtn) return;

    fetch("/api/auth/google/status")
      .then((res) => res.json())
      .then((data) => {
        if (!data.configured) {
          googleBtn.disabled = false;
          googleBtn.classList.add("btn-google-unconfigured");
          googleBtn.title = "Google OAuth is not configured in this environment (set GOOGLE_CLIENT_ID in .env)";

          // Check if badge already exists
          let badge = googleBtn.querySelector(".unconfigured-badge");
          if (!badge) {
            badge = document.createElement("span");
            badge.className = "unconfigured-badge";
            badge.textContent = "Dev Mode";
            googleBtn.appendChild(badge);
          }

          googleBtn.addEventListener("click", (e) => {
            e.preventDefault();
            const alertId = document.getElementById("login-alert") ? "login-alert" : "register-alert";
            showAlert(
              alertId,
              "info",
              "Google OAuth is not configured in this local environment (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET not set in .env). Please use Email & Password or Magic Link below."
            );
          });
        } else {
          googleBtn.disabled = false;
          googleBtn.classList.remove("btn-google-unconfigured");
          googleBtn.addEventListener("click", (e) => {
            e.preventDefault();
            googleBtn.disabled = true;
            fetch("/api/auth/google/start", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
            })
              .then((res) => {
                if (!res.ok) throw new Error("OAuth initiation failed");
                return res.json();
              })
              .then((result) => {
                if (result.url) {
                  window.location.href = result.url;
                }
              })
              .catch((err) => {
                const alertId = document.getElementById("login-alert") ? "login-alert" : "register-alert";
                showAlert(alertId, "error", "Unable to initiate Google Sign-In. " + err.message);
                googleBtn.disabled = false;
              });
          });
        }
      })
      .catch(() => {
        googleBtn.disabled = true;
      });
  }

  // ── Tab Navigation ──────────────────────────────────────────────────────────
  function initTabs() {
    const tabBtns = document.querySelectorAll(".tab-btn");
    tabBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetTab = btn.getAttribute("data-tab");
        tabBtns.forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));

        btn.classList.add("active");
        const pane = document.getElementById(targetTab);
        if (pane) pane.classList.add("active");
      });
    });
  }

  // ── Password Strength Evaluation ────────────────────────────────────────────
  function evaluatePassword(pwd) {
    let score = 0;
    if (pwd.length >= 8) score++;
    if (pwd.length >= 12) score++;
    if (/[a-z]/.test(pwd) && /[A-Z]/.test(pwd)) score++;
    if (/\d/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;

    if (pwd.length < 8) {
      return { level: 0, text: "Too short (min 8 chars)" };
    }
    if (score <= 2) {
      return { level: 1, text: "Weak" };
    }
    if (score === 3) {
      return { level: 2, text: "Fair" };
    }
    if (score === 4) {
      return { level: 3, text: "Good" };
    }
    return { level: 4, text: "Strong" };
  }

  function initPasswordMeter(inputId, meterId, textId) {
    const input = document.getElementById(inputId);
    const meter = document.getElementById(meterId);
    const label = document.getElementById(textId);
    if (!input || !meter || !label) return;

    const segments = meter.querySelectorAll(".strength-segment");

    input.addEventListener("input", () => {
      const val = input.value;
      if (!val) {
        segments.forEach((s) => (s.className = "strength-segment"));
        label.textContent = "";
        return;
      }

      const res = evaluatePassword(val);
      label.textContent = res.text;

      segments.forEach((seg, idx) => {
        seg.className = "strength-segment";
        if (idx < res.level) {
          if (res.level === 1) seg.classList.add("active-weak");
          else if (res.level === 2) seg.classList.add("active-fair");
          else if (res.level === 3) seg.classList.add("active-good");
          else if (res.level >= 4) seg.classList.add("active-strong");
        }
      });
    });
  }

  // ── Login Form Handler ──────────────────────────────────────────────────────
  function initLoginForm() {
    const form = document.getElementById("login-form");
    if (!form) return;

    const alertId = "login-alert";
    const mfaBox = document.getElementById("mfa-section");
    const submitBtn = form.querySelector('button[type="submit"]');

    // Inform user if redirected from unconfigured OAuth
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get("oauth") === "google_unconfigured") {
      showAlert(
        alertId,
        "info",
        "Google OAuth is not configured on this server (GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET not set in .env). Please sign in with your Email or Username below."
      );
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      hideAlert(alertId);

      const email = document.getElementById("login-email")?.value?.trim() || "";
      const password = document.getElementById("login-password")?.value || "";
      const rememberMe = document.getElementById("remember-me")?.checked || false;
      const totpCode = document.getElementById("login-totp")?.value?.trim() || null;
      const recoveryCode = document.getElementById("login-recovery")?.value?.trim() || null;

      submitBtn.disabled = true;

      fetch("/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        body: JSON.stringify({
          email: email,
          password: password,
          remember_me: rememberMe,
          totp_code: totpCode || null,
          recovery_code: recoveryCode || null,
        }),
      })
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(formatApiError(data, "Invalid email, username, or password."));
          }
          return data;
        })
        .then((data) => {
          if (data.two_factor_required) {
            if (mfaBox) {
              mfaBox.classList.add("show");
              showAlert(alertId, "info", "Two-factor authentication is required. Enter your code below.");
              const totpInput = document.getElementById("login-totp");
              if (totpInput) totpInput.focus();
            }
            submitBtn.disabled = false;
            return;
          }

          // Successful login
          showAlert(alertId, "success", "Signed in successfully! Redirecting...");
          const urlParams = new URLSearchParams(window.location.search);
          const redirect = urlParams.get("redirect") || "/dashboard/settings";
          setTimeout(() => {
            window.location.href = redirect;
          }, 400);
        })
        .catch((err) => {
          showAlert(alertId, "error", err.message);
          submitBtn.disabled = false;
        });
    });
  }

  // ── Magic Link Form Handler ─────────────────────────────────────────────────
  function initMagicLinkForm() {
    const form = document.getElementById("magic-link-form");
    if (!form) return;

    const alertId = "magic-alert";
    const submitBtn = form.querySelector('button[type="submit"]');

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      hideAlert(alertId);

      const email = document.getElementById("magic-email")?.value?.trim() || "";
      submitBtn.disabled = true;

      fetch("/api/auth/magic-link/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email }),
      })
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(formatApiError(data, "Request failed"));
          }
          return data;
        })
        .then((data) => {
          showAlert(alertId, "success", data.message || "A sign-in link has been sent to your email.");
          showDevInboxBanner("magic-dev-inbox", email, "magic");
          form.reset();
          submitBtn.disabled = false;
        })
        .catch((err) => {
          showAlert(alertId, "error", err.message);
          submitBtn.disabled = false;
        });
    });
  }

  // ── Register Form Handler ───────────────────────────────────────────────────
  function initRegisterForm() {
    const form = document.getElementById("register-form");
    if (!form) return;

    const alertId = "register-alert";
    const submitBtn = form.querySelector('button[type="submit"]');

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      hideAlert(alertId);

      const fullName = document.getElementById("register-name")?.value?.trim() || "";
      const usernameInput = document.getElementById("register-username");
      const username = usernameInput?.value?.trim() || "";
      const email = document.getElementById("register-email")?.value?.trim() || "";
      const password = document.getElementById("register-password")?.value || "";
      const confirmPassword = document.getElementById("register-confirm-password")?.value || "";

      if (password !== confirmPassword) {
        showAlert(alertId, "error", "Passwords do not match.");
        return;
      }

      if (password.length < 8) {
        showAlert(alertId, "error", "Password must be at least 8 characters long.");
        return;
      }

      submitBtn.disabled = true;

      fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          full_name: fullName || null,
          username: username || null,
          email: email,
          password: password,
        }),
      })
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(formatApiError(data, "Registration failed"));
          }
          return data;
        })
        .then((data) => {
          showAlert(alertId, "success", data.message || "Registration successful! Please check your email to verify your account.");
          showDevInboxBanner("register-dev-inbox", email, "verify");
          form.reset();
          submitBtn.disabled = false;
        })
        .catch((err) => {
          showAlert(alertId, "error", err.message);
          submitBtn.disabled = false;
        });
    });
  }

  // ── Forgot Password Form Handler ────────────────────────────────────────────
  function initForgotPasswordForm() {
    const form = document.getElementById("forgot-password-form");
    if (!form) return;

    const alertId = "forgot-alert";
    const submitBtn = form.querySelector('button[type="submit"]');

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      hideAlert(alertId);

      const email = document.getElementById("forgot-email")?.value?.trim() || "";
      submitBtn.disabled = true;

      fetch("/api/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email }),
      })
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          return data;
        })
        .then((data) => {
          showAlert(alertId, "success", data.message || "If an account exists, a reset link has been dispatched.");
          showDevInboxBanner("forgot-dev-inbox", email, "reset");
          form.reset();
          submitBtn.disabled = false;
        })
        .catch((err) => {
          showAlert(alertId, "error", err.message);
          submitBtn.disabled = false;
        });
    });
  }

  // ── Reset Password Form Handler ─────────────────────────────────────────────
  function initResetPasswordForm() {
    const forgotCard = document.getElementById("forgot-password-card");
    const resetCard = document.getElementById("reset-password-card");
    const form = document.getElementById("reset-password-form");
    if (!form) return;

    const alertId = "reset-alert";
    const submitBtn = form.querySelector('button[type="submit"]');

    const urlParams = new URLSearchParams(window.location.search);
    const token = urlParams.get("token") || "";

    if (token) {
      if (forgotCard) forgotCard.classList.add("hidden");
      if (resetCard) resetCard.classList.remove("hidden");
    } else {
      if (forgotCard) forgotCard.classList.remove("hidden");
      if (resetCard) resetCard.classList.add("hidden");
      return;
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      hideAlert(alertId);

      const newPassword = document.getElementById("reset-password")?.value || "";
      const confirmPassword = document.getElementById("reset-confirm-password")?.value || "";

      if (newPassword !== confirmPassword) {
        showAlert(alertId, "error", "Passwords do not match.");
        return;
      }

      submitBtn.disabled = true;

      fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: token,
          new_password: newPassword,
        }),
      })
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(formatApiError(data, "Password reset failed"));
          }
          return data;
        })
        .then(() => {
          showAlert(alertId, "success", "Password successfully reset! Redirecting to login...");
          setTimeout(() => {
            window.location.href = "/auth/login";
          }, 1200);
        })
        .catch((err) => {
          showAlert(alertId, "error", err.message);
          submitBtn.disabled = false;
        });
    });
  }

  // ── Verify Email Auto-Processor ─────────────────────────────────────────────
  function initVerifyEmail() {
    const verifyContainer = document.getElementById("verify-email-container");
    if (!verifyContainer) return;

    const alertId = "verify-email-alert";
    const urlParams = new URLSearchParams(window.location.search);
    const token = urlParams.get("token") || "";

    if (!token) {
      showAlert(alertId, "error", "Verification token is missing.");
      return;
    }

    fetch("/api/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: token }),
    })
      .then(async (res) => {
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(formatApiError(data, "Verification failed"));
        }
        return data;
      })
      .then((data) => {
        showAlert(alertId, "success", data.message || "Email verified successfully!");
        const continueBtn = document.getElementById("verify-continue-btn");
        if (continueBtn) continueBtn.classList.remove("hidden");
      })
      .catch((err) => {
        showAlert(alertId, "error", err.message);
      });
  }

  // ── Magic Link Auto-Processor ───────────────────────────────────────────────
  function initMagicLinkVerify() {
    const magicContainer = document.getElementById("magic-link-container");
    if (!magicContainer) return;

    const alertId = "magic-verify-alert";
    const urlParams = new URLSearchParams(window.location.search);
    const token = urlParams.get("token") || "";

    if (!token) {
      showAlert(alertId, "error", "Sign-in token is missing.");
      return;
    }

    fetch("/api/auth/magic-link/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: token }),
    })
      .then(async (res) => {
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(formatApiError(data, "Sign-in link failed or expired"));
        }
        return data;
      })
      .then(() => {
        showAlert(alertId, "success", "Signed in successfully! Redirecting...");
        setTimeout(() => {
          window.location.href = "/dashboard/settings";
        }, 500);
      })
      .catch((err) => {
        showAlert(alertId, "error", err.message);
      });
  }

  // ── DOM Ready Initializer ───────────────────────────────────────────────────
  document.addEventListener("DOMContentLoaded", () => {
    initGoogleOAuth();
    initTabs();
    initPasswordToggles();
    initPasswordChecklist();
    initPasswordMeter("register-password", "register-strength-meter", "register-strength-text");
    initPasswordMeter("reset-password", "reset-strength-meter", "reset-strength-text");
    initLoginForm();
    initMagicLinkForm();
    initRegisterForm();
    initForgotPasswordForm();
    initResetPasswordForm();
    initVerifyEmail();
    initMagicLinkVerify();
  });
})();
