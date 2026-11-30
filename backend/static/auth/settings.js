/**
 * PromptGuard-AI Enterprise Settings & Security Dashboard
 * Strict CSP compliant (zero inline scripts, zero innerHTML)
 */
"use strict";

(function () {
  // ── Cookie & CSRF Utilities ────────────────────────────────────────────────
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

  // ── Alert Helper ───────────────────────────────────────────────────────────
  function showAlert(message, type) {
    type = type || "info";
    const alertBox = document.getElementById("settings-alert");
    if (!alertBox) return;
    alertBox.className = "alert alert-" + type + " show";
    alertBox.textContent = message;
    alertBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function hideAlert() {
    const alertBox = document.getElementById("settings-alert");
    if (alertBox) {
      alertBox.className = "alert";
      alertBox.textContent = "";
    }
  }

  // ── Unified API Error Formatter ─────────────────────────────────────────────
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

  // ── Modal Helpers ──────────────────────────────────────────────────────────
  function openModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.add("show");
  }

  function closeModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.remove("show");
  }

  // ── State Storage ──────────────────────────────────────────────────────────
  let currentUser = null;
  let isTwoFactorActive = false;
  let hasAccountPassword = true;
  let userPreferences = {};

  // ── Load User Profile ──────────────────────────────────────────────────────
  function loadUserProfile() {
    fetch("/api/auth/me")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/auth/login?redirect=/dashboard/settings";
          throw new Error("Unauthorized");
        }
        return res.json();
      })
      .then((data) => {
        currentUser = data.user || data;
        isTwoFactorActive = Boolean(data.two_factor_enabled);
        hasAccountPassword = data.has_password !== undefined ? Boolean(data.has_password) : true;

        try {
          userPreferences = typeof data.preferences_json === "string"
            ? JSON.parse(data.preferences_json || "{}")
            : (data.preferences_json || {});
        } catch {
          userPreferences = {};
        }

        // Credentials table
        const emailEl = document.getElementById("user-email");
        const nameEl = document.getElementById("user-name");
        const roleEl = document.getElementById("user-role");
        const verifiedBadge = document.getElementById("settings-email-verified-badge");

        if (emailEl) emailEl.textContent = currentUser.email || "";
        if (nameEl) nameEl.textContent = currentUser.full_name || currentUser.name || "—";
        if (roleEl) roleEl.textContent = (currentUser.role || "USER").toUpperCase();
        if (verifiedBadge) {
          if (currentUser.is_verified) {
            verifiedBadge.textContent = "Verified";
            verifiedBadge.className = "badge badge-success badge-spaced";
          } else {
            verifiedBadge.textContent = "Unverified";
            verifiedBadge.className = "badge badge-warning badge-spaced";
          }
        }

        // Editable profile inputs
        const editName = document.getElementById("settings-profile-name");
        const editUsername = document.getElementById("settings-profile-username");
        const editRole = document.getElementById("settings-profile-role");
        const editOrg = document.getElementById("settings-profile-org");
        const editTz = document.getElementById("settings-profile-timezone");
        const editBio = document.getElementById("settings-profile-bio");

        if (editName) editName.value = currentUser.full_name || currentUser.name || "";
        if (editUsername) editUsername.value = data.username || currentUser.username || "";
        if (editRole) editRole.value = data.role_title || currentUser.role_title || "";
        if (editOrg) editOrg.value = data.organization || currentUser.organization || "";
        if (editTz && (data.timezone || currentUser.timezone)) {
          editTz.value = data.timezone || currentUser.timezone;
        }
        if (editBio) editBio.value = data.bio || currentUser.bio || "";

        // Avatar Studio
        const avatarImg = document.getElementById("settings-avatar-img");
        const avatarFallback = document.getElementById("settings-avatar-fallback");
        const avatarData = data.avatar_url || data.avatar_data || currentUser.avatar_data;
        const initials = (currentUser.full_name || currentUser.name || currentUser.email || "U").charAt(0).toUpperCase();

        const presetColors = {
          cyan: "linear-gradient(135deg, #0284c7, #06b6d4)",
          indigo: "linear-gradient(135deg, #4f46e5, #818cf8)",
          emerald: "linear-gradient(135deg, #059669, #10b981)",
          amber: "linear-gradient(135deg, #d97706, #f59e0b)"
        };
        const activePreset = data.avatar_preset || currentUser.avatar_preset || "cyan";

        if (avatarFallback) {
          avatarFallback.textContent = initials;
          if (presetColors[activePreset]) {
            avatarFallback.style.background = presetColors[activePreset];
          }
        }

        if (avatarData && avatarImg && avatarFallback) {
          avatarImg.src = avatarData;
          avatarImg.onerror = () => {
            avatarImg.classList.add("settings-avatar-img-hidden");
            avatarFallback.classList.remove("u-hidden");
          };
          avatarImg.classList.remove("settings-avatar-img-hidden");
          avatarFallback.classList.add("u-hidden");
        } else if (avatarImg && avatarFallback) {
          avatarImg.classList.add("settings-avatar-img-hidden");
          avatarFallback.classList.remove("u-hidden");
        }

        // 2FA Badge & Toggle Button
        const tfaStatusEl = document.getElementById("tfa-status-badge");
        const tfaBtn = document.getElementById("tfa-toggle-btn");
        if (tfaStatusEl && tfaBtn) {
          if (isTwoFactorActive) {
            tfaStatusEl.className = "badge badge-success";
            tfaStatusEl.textContent = "Enabled (Protected)";
            tfaBtn.textContent = "Disable 2FA";
            tfaBtn.className = "btn-secondary";
          } else {
            tfaStatusEl.className = "badge badge-warning";
            tfaStatusEl.textContent = "Disabled (Vulnerable)";
            tfaBtn.textContent = "Enable 2FA";
            tfaBtn.className = "btn-primary";
          }
        }

        // Connected accounts list
        const oauthListEl = document.getElementById("connected-accounts-list");
        if (oauthListEl) {
          while (oauthListEl.firstChild) oauthListEl.removeChild(oauthListEl.firstChild);
          const accounts = data.connected_accounts || [];
          if (accounts.length === 0) {
            const emptySpan = document.createElement("span");
            emptySpan.className = "badge badge-muted";
            emptySpan.textContent = "No external OAuth accounts linked";
            oauthListEl.appendChild(emptySpan);
          } else {
            accounts.forEach((acc) => {
              const pill = document.createElement("span");
              pill.className = "badge badge-success badge-spaced";
              pill.textContent = (acc.provider || "oauth").toUpperCase() + " (Connected)";
              oauthListEl.appendChild(pill);
            });
          }
        }

        // Connected Sign-In Methods Status Card
        const pwdStatus = document.getElementById("connected-password-status");
        const googleStatus = document.getElementById("connected-google-status");
        if (pwdStatus) {
          if (hasAccountPassword) {
            pwdStatus.className = "badge badge-success";
            pwdStatus.textContent = "Configured";
          } else {
            pwdStatus.className = "badge badge-warning";
            pwdStatus.textContent = "Not Set (OAuth Only)";
          }
        }
        if (googleStatus) {
          const hasGoogle = (data.connected_accounts || []).some((a) => (a.provider || "").toLowerCase() === "google");
          if (hasGoogle) {
            googleStatus.className = "badge badge-success";
            googleStatus.textContent = "Connected";
          } else {
            googleStatus.className = "badge badge-muted";
            googleStatus.textContent = "Not Connected";
          }
        }

        // Password change form configuration (handles OAuth users without password)
        const currentPwdGroup = document.getElementById("settings-pwd-current-group");
        const oauthNotice = document.getElementById("settings-pwd-oauth-notice");
        const pwdCardTitle = document.getElementById("settings-pwd-card-title");
        const pwdSubmitBtn = document.getElementById("settings-password-submit-btn");

        if (currentPwdGroup && oauthNotice) {
          if (hasAccountPassword) {
            currentPwdGroup.classList.remove("u-hidden");
            oauthNotice.classList.add("u-hidden");
            if (pwdCardTitle) pwdCardTitle.textContent = "Password & Sign-In Security";
            if (pwdSubmitBtn) pwdSubmitBtn.textContent = "Update Password";
          } else {
            currentPwdGroup.classList.add("u-hidden");
            oauthNotice.classList.remove("u-hidden");
            if (pwdCardTitle) pwdCardTitle.textContent = "Set Account Password";
            if (pwdSubmitBtn) pwdSubmitBtn.textContent = "Set Account Password";
          }
        }

        // Populate Preferences: Density, Landing, A11y
        const densitySelect = document.getElementById("settings-density-select");
        const landingSelect = document.getElementById("settings-landing-select");
        const a11yToggle = document.getElementById("settings-a11y-toggle");

        if (densitySelect && userPreferences.density) {
          densitySelect.value = userPreferences.density;
          document.body.classList.toggle("pg-compact-density", userPreferences.density === "compact");
        }
        if (landingSelect && userPreferences.landing_view) {
          landingSelect.value = userPreferences.landing_view;
        }
        if (a11yToggle && userPreferences.reduced_motion !== undefined) {
          a11yToggle.checked = Boolean(userPreferences.reduced_motion);
        }

        // Populate Guardrails Preferences
        const policyMode = userPreferences.policy_mode || "sanitize";
        const radio = document.querySelector('input[name="policy_mode"][value="' + policyMode + '"]');
        if (radio) radio.checked = true;

        const notifToast = document.getElementById("notify-threat-toasts");
        const notifDevice = document.getElementById("notify-new-device");
        const notifRate = document.getElementById("notify-rate-limit");
        const notifDigest = document.getElementById("notify-weekly-digest");
        const retentionSelect = document.getElementById("settings-retention-select");

        if (notifToast && userPreferences.notify_threat_toasts !== undefined) notifToast.checked = Boolean(userPreferences.notify_threat_toasts);
        if (notifDevice && userPreferences.notify_new_device !== undefined) notifDevice.checked = Boolean(userPreferences.notify_new_device);
        if (notifRate && userPreferences.notify_rate_limit !== undefined) notifRate.checked = Boolean(userPreferences.notify_rate_limit);
        if (notifDigest && userPreferences.notify_weekly_digest !== undefined) notifDigest.checked = Boolean(userPreferences.notify_weekly_digest);
        if (retentionSelect && userPreferences.retention) retentionSelect.value = userPreferences.retention;

        // Sync Language card highlight
        const activeLang = data.language_preference || localStorage.getItem("pg_lang") || "en";
        const enCard = document.getElementById("settings-lang-card-en");
        const bnCard = document.getElementById("settings-lang-card-bn");
        if (enCard && bnCard) {
          if (activeLang === "bn") {
            bnCard.classList.add("active");
            enCard.classList.remove("active");
          } else {
            enCard.classList.add("active");
            bnCard.classList.remove("active");
          }
        }
      })
      .catch((err) => {
        if (err.message !== "Unauthorized") {
          showAlert("Failed to load user profile: " + err.message, "error");
        }
      });
  }

  // ── Load Active Sessions ───────────────────────────────────────────────────
  function loadActiveSessions() {
    const tableBody = document.getElementById("sessions-tbody");
    if (!tableBody) return;

    fetch("/api/auth/sessions")
      .then((res) => {
        if (!res.ok) throw new Error("Could not load sessions");
        return res.json();
      })
      .then((data) => {
        while (tableBody.firstChild) tableBody.removeChild(tableBody.firstChild);
        const sessions = data.sessions || [];

        if (sessions.length === 0) {
          const emptyTr = document.createElement("tr");
          const emptyTd = document.createElement("td");
          emptyTd.colSpan = 5;
          emptyTd.className = "text-center";
          emptyTd.textContent = "No active sessions found.";
          emptyTr.appendChild(emptyTd);
          tableBody.appendChild(emptyTr);
          return;
        }

        sessions.forEach((s) => {
          const tr = document.createElement("tr");

          const tdDevice = document.createElement("td");
          tdDevice.textContent = s.device_label || "Desktop Browser";

          const tdIp = document.createElement("td");
          tdIp.textContent = s.ip_address || "—";

          const tdCreated = document.createElement("td");
          tdCreated.textContent = s.created_at ? new Date(s.created_at).toLocaleString() : "—";

          const tdLast = document.createElement("td");
          tdLast.textContent = s.last_used_at ? new Date(s.last_used_at).toLocaleString() : "Just now";

          const tdAction = document.createElement("td");
          if (s.is_current) {
            const badge = document.createElement("span");
            badge.className = "badge badge-success";
            badge.textContent = "Current Session";
            tdAction.appendChild(badge);
          } else {
            const revokeBtn = document.createElement("button");
            revokeBtn.type = "button";
            revokeBtn.className = "btn-secondary btn-compact";
            revokeBtn.textContent = "Revoke";
            revokeBtn.addEventListener("click", () => revokeSession(s.id));
            tdAction.appendChild(revokeBtn);
          }

          tr.appendChild(tdDevice);
          tr.appendChild(tdIp);
          tr.appendChild(tdCreated);
          tr.appendChild(tdLast);
          tr.appendChild(tdAction);

          tableBody.appendChild(tr);
        });
      })
      .catch((err) => {
        showAlert("Failed to load active sessions: " + err.message, "error");
      });
  }

  function revokeSession(sessionId) {
    if (!confirm("Are you sure you want to revoke this session?")) return;

    fetch("/api/auth/sessions/" + encodeURIComponent(sessionId) + "/revoke", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
    })
      .then((res) => {
        if (!res.ok) throw new Error("Revocation failed");
        return res.json();
      })
      .then(() => {
        showAlert("Session successfully revoked.", "success");
        loadActiveSessions();
      })
      .catch((err) => {
        showAlert(err.message, "error");
      });
  }

  function initLogoutAll() {
    const btn = document.getElementById("logout-all-btn");
    if (!btn) return;

    btn.addEventListener("click", () => {
      if (!confirm("This will log you out of all devices including this one. Continue?")) return;

      fetch("/api/auth/logout-all", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
      })
        .then(() => {
          window.location.href = "/auth/login?msg=logged_out_all";
        })
        .catch((err) => {
          showAlert("Sign-out failed: " + err.message, "error");
        });
    });
  }

  // ── Personal Security Activity Log ─────────────────────────────────────────
  function loadSecurityActivity() {
    const tbody = document.getElementById("settings-activity-tbody");
    if (!tbody) return;

    fetch("/api/auth/me/activity")
      .then((res) => {
        if (!res.ok) throw new Error("Could not load security activity log");
        return res.json();
      })
      .then((data) => {
        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
        const events = data.events || [];

        if (events.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 5;
          td.className = "text-center";
          td.textContent = "No security events recorded yet.";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }

        events.forEach((ev) => {
          const tr = document.createElement("tr");

          const tdTime = document.createElement("td");
          tdTime.textContent = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : "—";

          const tdType = document.createElement("td");
          const typeBadge = document.createElement("span");
          typeBadge.className = "badge badge-muted";
          typeBadge.textContent = (ev.event_type || "EVENT").replace(/_/g, " ").toUpperCase();
          tdType.appendChild(typeBadge);

          const tdStatus = document.createElement("td");
          const statusBadge = document.createElement("span");
          const statusVal = (ev.status || "SUCCESS").toUpperCase();
          statusBadge.className = statusVal === "SUCCESS" ? "badge badge-success" : "badge badge-danger";
          statusBadge.textContent = statusVal;
          tdStatus.appendChild(statusBadge);

          const tdIp = document.createElement("td");
          tdIp.textContent = ev.ip_address || "127.0.0.1";

          const tdUa = document.createElement("td");
          tdUa.textContent = (ev.user_agent || "Client Browser").substring(0, 48);

          tr.appendChild(tdTime);
          tr.appendChild(tdType);
          tr.appendChild(tdStatus);
          tr.appendChild(tdIp);
          tr.appendChild(tdUa);

          tbody.appendChild(tr);
        });
      })
      .catch(() => {
        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "text-center text-muted";
        td.textContent = "Security activity is recorded for authenticated sessions.";
        tr.appendChild(td);
        tbody.appendChild(tr);
      });
  }

  // ── Two-Factor Authentication Setup & Disable ──────────────────────────────
  function initTwoFactor() {
    const toggleBtn = document.getElementById("tfa-toggle-btn");
    const setupModal = "tfa-setup-modal";
    const disableModal = "tfa-disable-modal";

    if (!toggleBtn) return;

    toggleBtn.addEventListener("click", () => {
      if (isTwoFactorActive) {
        openModal(disableModal);
      } else {
        fetch("/api/auth/2fa/setup", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
        })
          .then((res) => {
            if (!res.ok) throw new Error("Failed to initialize 2FA setup");
            return res.json();
          })
          .then((data) => {
            const qrImg = document.getElementById("tfa-qr-code");
            const manualKey = document.getElementById("tfa-secret-key");
            if (qrImg) qrImg.src = data.qr_code_data_url;
            if (manualKey) manualKey.textContent = data.secret;

            const codeInput = document.getElementById("tfa-verify-code");
            if (codeInput) codeInput.value = "";

            const s1 = document.getElementById("tfa-setup-step1");
            const s2 = document.getElementById("tfa-setup-step2");
            if (s1) s1.classList.remove("u-hidden");
            if (s2) s2.classList.add("u-hidden");

            openModal(setupModal);
          })
          .catch((err) => {
            showAlert(err.message, "error");
          });
      }
    });

    const verifyForm = document.getElementById("tfa-verify-form");
    if (verifyForm) {
      verifyForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const codeInput = document.getElementById("tfa-verify-code");
        const code = codeInput ? codeInput.value.trim() : "";

        fetch("/api/auth/2fa/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify({ code: code }),
        })
          .then((res) => {
            if (!res.ok) throw new Error("Invalid authenticator code. Check clock synchronization.");
            return res.json();
          })
          .then((data) => {
            const codesGrid = document.getElementById("recovery-codes-grid");
            if (codesGrid && data.recovery_codes) {
              while (codesGrid.firstChild) codesGrid.removeChild(codesGrid.firstChild);
              data.recovery_codes.forEach((rc) => {
                const div = document.createElement("div");
                div.textContent = rc;
                codesGrid.appendChild(div);
              });
            }
            const s1 = document.getElementById("tfa-setup-step1");
            const s2 = document.getElementById("tfa-setup-step2");
            if (s1) s1.classList.add("u-hidden");
            if (s2) s2.classList.remove("u-hidden");
          })
          .catch((err) => {
            alert(err.message);
          });
      });
    }

    const doneBtn = document.getElementById("tfa-done-btn");
    if (doneBtn) {
      doneBtn.addEventListener("click", () => {
        closeModal(setupModal);
        loadUserProfile();
        showAlert("Two-factor authentication is now active and protecting your account.", "success");
      });
    }

    const disableForm = document.getElementById("tfa-disable-form");
    if (disableForm) {
      disableForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const pwdInput = document.getElementById("tfa-disable-password");
        const pwd = pwdInput ? pwdInput.value : "";

        fetch("/api/auth/2fa/disable", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify({ password: pwd || null }),
        })
          .then((res) => {
            if (!res.ok) throw new Error("Incorrect password or verification error");
            return res.json();
          })
          .then(() => {
            closeModal(disableModal);
            loadUserProfile();
            showAlert("Two-factor authentication has been disabled.", "info");
          })
          .catch((err) => {
            alert(err.message);
          });
      });
    }
  }

  // ── Password Change / Set Form ─────────────────────────────────────────────
  function initPasswordChangeForm() {
    const form = document.getElementById("settings-password-form");
    const statusEl = document.getElementById("settings-pwd-save-status");
    const newPwdInput = document.getElementById("settings-pwd-new");
    const confirmPwdInput = document.getElementById("settings-pwd-confirm");
    const currentPwdInput = document.getElementById("settings-pwd-current");
    const meter = document.getElementById("settings-pwd-meter");
    const strengthText = document.getElementById("settings-pwd-strength-text");

    if (newPwdInput && meter && strengthText) {
      newPwdInput.addEventListener("input", () => {
        const val = newPwdInput.value;
        let score = 0;
        if (val.length >= 8) score++;
        if (/[A-Z]/.test(val)) score++;
        if (/[a-z]/.test(val)) score++;
        if (/[0-9]/.test(val) || /[^A-Za-z0-9]/.test(val)) score++;

        meter.className = "password-strength-fill";
        if (val.length === 0) {
          strengthText.textContent = "Enter new password";
        } else if (score <= 1) {
          meter.classList.add("weak");
          strengthText.textContent = "Weak — Add uppercase, numbers, or symbols";
        } else if (score === 2) {
          meter.classList.add("fair");
          strengthText.textContent = "Fair — Make it longer or add variety";
        } else if (score === 3) {
          meter.classList.add("good");
          strengthText.textContent = "Good — Meets enterprise security requirements";
        } else {
          meter.classList.add("strong");
          strengthText.textContent = "Strong — Excellent password entropy";
        }
      });
    }

    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const currentPwd = currentPwdInput ? currentPwdInput.value : "";
        const newPwd = newPwdInput ? newPwdInput.value : "";
        const confirmPwd = confirmPwdInput ? confirmPwdInput.value : "";

        if (newPwd !== confirmPwd) {
          showAlert("New password and confirmation do not match.", "error");
          return;
        }

        if (newPwd.length < 8) {
          showAlert("Password must be at least 8 characters long.", "error");
          return;
        }

        const payload = {
          new_password: newPwd,
        };
        if (hasAccountPassword) {
          payload.current_password = currentPwd;
        }

        fetch("/api/auth/change-password", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          credentials: "same-origin",
          body: JSON.stringify(payload),
        })
          .then((res) => res.json().then((d) => ({ ok: res.ok, data: d })))
          .then(({ ok, data }) => {
            if (ok) {
              if (currentPwdInput) currentPwdInput.value = "";
              if (newPwdInput) newPwdInput.value = "";
              if (confirmPwdInput) confirmPwdInput.value = "";
              if (meter) meter.className = "password-strength-fill";
              if (strengthText) strengthText.textContent = "Enter new password";

              if (statusEl) {
                statusEl.textContent = "✓ Password updated successfully!";
                statusEl.classList.remove("u-hidden");
                setTimeout(() => { statusEl.classList.add("u-hidden"); }, 4000);
              }
              showAlert("Your account password has been updated successfully.", "success");
              loadUserProfile();
              loadSecurityActivity();
            } else {
              showAlert(formatApiError(data, "Password change failed"), "error");
            }
          })
          .catch((err) => {
            showAlert("Network error: " + err.message, "error");
          });
      });
    }
  }

  // ── GDPR Data Export & Security Log Export ──────────────────────────────────
  function initDataExport() {
    const dataBtn = document.getElementById("export-data-btn");
    const logBtn = document.getElementById("export-log-btn");
    const secLogBtn = document.getElementById("export-security-log-btn");

    function downloadEndpoint(endpoint, filename) {
      fetch(endpoint)
        .then((res) => {
          if (!res.ok) throw new Error("Export request failed");
          return res.json();
        })
        .then((data) => {
          const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
          showAlert("Download started: " + filename, "success");
        })
        .catch((err) => {
          showAlert(err.message, "error");
        });
    }

    if (dataBtn) {
      dataBtn.addEventListener("click", () => {
        downloadEndpoint("/api/auth/export-data", `promptguard_account_${Date.now()}.json`);
      });
    }

    if (logBtn) {
      logBtn.addEventListener("click", () => {
        downloadEndpoint("/api/auth/export-security-log", `promptguard_security_log_${Date.now()}.json`);
      });
    }

    if (secLogBtn) {
      secLogBtn.addEventListener("click", () => {
        downloadEndpoint("/api/auth/export-security-log", `promptguard_security_log_${Date.now()}.json`);
      });
    }
  }

  // ── Account Deletion ───────────────────────────────────────────────────────
  function initAccountDeletion() {
    const deleteBtn = document.getElementById("delete-account-btn");
    const modalId = "delete-account-modal";
    const confirmForm = document.getElementById("delete-account-form");

    if (deleteBtn) {
      deleteBtn.addEventListener("click", () => openModal(modalId));
    }

    if (confirmForm) {
      confirmForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const pwdInput = document.getElementById("delete-account-password");
        const pwd = pwdInput ? pwdInput.value : "";

        fetch("/api/auth/account", {
          method: "DELETE",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify({ password: pwd || null }),
        })
          .then((res) => {
            if (!res.ok) throw new Error("Account deletion rejected. Check your password.");
            return res.json();
          })
          .then(() => {
            window.location.href = "/auth/login?msg=account_deleted";
          })
          .catch((err) => {
            alert(err.message);
          });
      });
    }
  }

  // ── Modal Dismissals ───────────────────────────────────────────────────────
  function initModalDismissals() {
    document.querySelectorAll(".modal-close, .modal-cancel").forEach((btn) => {
      btn.addEventListener("click", () => {
        const modal = btn.closest(".modal-overlay");
        if (modal) modal.classList.remove("show");
      });
    });
  }

  // ── Settings 5-Tab Switcher ────────────────────────────────────────────────
  function initSettingsTabs() {
    const tabs = [
      { id: "profile", btnId: "settings-tab-btn-profile", panelId: "panel-tab-profile" },
      { id: "appearance", btnId: "settings-tab-btn-appearance", panelId: "panel-tab-appearance" },
      { id: "security", btnId: "settings-tab-btn-security", panelId: "panel-tab-security" },
      { id: "guardrails", btnId: "settings-tab-btn-guardrails", panelId: "panel-tab-guardrails" },
      { id: "privacy", btnId: "settings-tab-btn-privacy", panelId: "panel-tab-privacy" },
    ];

    function activateTab(tabId) {
      const match = tabs.find((t) => t.id === tabId || t.btnId === tabId || t.panelId === tabId);
      if (!match) return;

      tabs.forEach((t) => {
        const b = document.getElementById(t.btnId);
        const p = document.getElementById(t.panelId);
        if (b) {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        }
        if (p) {
          p.classList.add("hidden");
        }
      });

      const btn = document.getElementById(match.btnId);
      const targetPanel = document.getElementById(match.panelId);
      if (btn) {
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
      }
      if (targetPanel) {
        targetPanel.classList.remove("hidden");
      }
    }

    tabs.forEach(({ id, btnId }) => {
      const btn = document.getElementById(btnId);
      if (!btn) return;

      btn.addEventListener("click", () => {
        activateTab(id);
        if (history.replaceState) {
          history.replaceState(null, "", "#" + id);
        }
      });
    });

    // Deep linking via URL hash: #profile, #appearance, #security, #guardrails, #privacy
    function handleHash() {
      const rawHash = (window.location.hash || "").replace("#", "").toLowerCase();
      if (rawHash === "2fa" || rawHash === "security" || rawHash === "mfa") {
        activateTab("security");
      } else if (rawHash === "appearance" || rawHash === "theme" || rawHash === "lang") {
        activateTab("appearance");
      } else if (rawHash === "guardrails" || rawHash === "policies") {
        activateTab("guardrails");
      } else if (rawHash === "privacy" || rawHash === "gdpr") {
        activateTab("privacy");
      } else if (rawHash === "profile") {
        activateTab("profile");
      }
    }
    window.addEventListener("hashchange", handleHash);
    handleHash();
  }

  // ── Avatar Studio Handlers (10 MB Limit, Local Preview, Pillow WebP) ───────
  function initAvatarStudio() {
    const fileInput = document.getElementById("settings-avatar-file-input");
    const uploadBtn = document.getElementById("settings-avatar-upload-btn");
    const removeBtn = document.getElementById("settings-avatar-remove-btn");
    const avatarImg = document.getElementById("settings-avatar-img");
    const avatarFallback = document.getElementById("settings-avatar-fallback");

    if (uploadBtn && fileInput) {
      uploadBtn.addEventListener("click", () => fileInput.click());
    }

    if (fileInput) {
      fileInput.addEventListener("change", () => {
        const file = fileInput.files && fileInput.files[0];
        fileInput.value = ""; // Reset immediately so re-selecting same photo works
        if (!file) return;

        // 10 MB Client-Side Check
        if (file.size > 10 * 1024 * 1024) {
          showAlert("Avatar file size must be less than 10 MB.", "error");
          return;
        }

        // Instant local preview via Blob URL
        const previewUrl = URL.createObjectURL(file);
        if (avatarImg) {
          avatarImg.src = previewUrl;
          avatarImg.classList.remove("settings-avatar-img-hidden");
        }
        if (avatarFallback) {
          avatarFallback.classList.add("u-hidden");
        }

        showAlert("Uploading and optimizing photo (up to 10 MB)...", "info");

        // Read as base64 JSON payload to bypass python-multipart boundary issues
        const reader = new FileReader();
        reader.onerror = () => {
          showAlert("Could not read local file from PC.", "error");
          loadUserProfile();
        };
        reader.onload = async () => {
          try {
            let csrf = getCsrfToken();
            if (!csrf) {
              const cRes = await fetch("/api/auth/csrf", { credentials: "same-origin" });
              const cData = await cRes.json().catch(() => ({}));
              csrf = cData.csrf_token || getCsrfToken();
            }

            const res = await fetch("/api/auth/me/avatar", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
              },
              credentials: "same-origin",
              body: JSON.stringify({
                image_data: reader.result,
                filename: file.name,
              }),
            });
            const data = await res.json().catch(() => ({}));

            if (res.ok) {
              showAlert("Avatar photo updated and optimized successfully!", "success");
              const avatarVersionUrl = data.avatar_url || ("/api/auth/me/avatar?t=" + Date.now());
              if (avatarImg) {
                avatarImg.src = avatarVersionUrl;
                avatarImg.onerror = () => {
                  avatarImg.classList.add("settings-avatar-img-hidden");
                  if (avatarFallback) avatarFallback.classList.remove("u-hidden");
                };
              }
              const topbarAvatar = document.querySelector(".pg-user-chip-avatar");
              if (topbarAvatar) {
                topbarAvatar.src = avatarVersionUrl;
              }
              loadUserProfile();
              loadSecurityActivity();
            } else {
              showAlert("Avatar upload failed: " + formatApiError(data, "Invalid image format"), "error");
              loadUserProfile();
            }
          } catch (err) {
            showAlert("Upload network error: " + err.message, "error");
            loadUserProfile();
          }
        };
        reader.readAsDataURL(file);
      });
    }

    if (removeBtn) {
      removeBtn.addEventListener("click", async () => {
        try {
          let csrf = getCsrfToken();
          if (!csrf) {
            const cRes = await fetch("/api/auth/csrf", { credentials: "same-origin" });
            const cData = await cRes.json().catch(() => ({}));
            csrf = cData.csrf_token || getCsrfToken();
          }
          const res = await fetch("/api/auth/me/avatar", {
            method: "DELETE",
            headers: {
              "X-CSRF-Token": csrf,
            },
            credentials: "same-origin",
          });
          if (res.ok) {
            showAlert("Avatar removed. Restored initials fallback.", "info");
            loadUserProfile();
            loadSecurityActivity();
          } else {
            const data = await res.json().catch(() => ({}));
            showAlert("Failed to remove avatar: " + formatApiError(data, "Server error"), "error");
          }
        } catch (err) {
          showAlert("Failed to remove avatar: " + err.message, "error");
        }
      });
    }

    // Color chips with permanent persistence to SQLite
    const presets = [
      { id: "settings-preset-cyan", name: "cyan", color: "linear-gradient(135deg, #0284c7, #06b6d4)" },
      { id: "settings-preset-indigo", name: "indigo", color: "linear-gradient(135deg, #4f46e5, #818cf8)" },
      { id: "settings-preset-emerald", name: "emerald", color: "linear-gradient(135deg, #059669, #10b981)" },
      { id: "settings-preset-amber", name: "amber", color: "linear-gradient(135deg, #d97706, #f59e0b)" },
    ];

    presets.forEach(({ id, name, color }) => {
      const chip = document.getElementById(id);
      if (chip) {
        chip.addEventListener("click", async () => {
          presets.forEach((p) => {
            const other = document.getElementById(p.id);
            if (other) other.classList.remove("active");
          });
          chip.classList.add("active");
          if (avatarFallback) {
            avatarFallback.style.background = color;
          }
          // Persist choice to SQLite
          try {
            await fetch("/api/auth/me/avatar/preset", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": getCsrfToken(),
              },
              credentials: "same-origin",
              body: JSON.stringify({ preset: name }),
            });
          } catch {}
        });
      }
    });
  }

  // ── Profile Editable Form ──────────────────────────────────────────────────
  function initProfileForm() {
    const form = document.getElementById("settings-profile-form");
    const statusEl = document.getElementById("settings-profile-save-status");
    if (!form) return;

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const fullName = (document.getElementById("settings-profile-name").value || "").trim();
      const username = (document.getElementById("settings-profile-username").value || "").trim();
      const roleTitle = (document.getElementById("settings-profile-role").value || "").trim();
      const org = (document.getElementById("settings-profile-org").value || "").trim();
      const tzSelect = document.getElementById("settings-profile-timezone");
      const timezone = tzSelect ? tzSelect.value : "Asia/Dhaka";
      const bio = (document.getElementById("settings-profile-bio").value || "").trim();

      fetch("/api/auth/me", {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        credentials: "same-origin",
        body: JSON.stringify({
          full_name: fullName || null,
          username: username || null,
          role_title: roleTitle || null,
          organization: org || null,
          timezone: timezone || null,
          bio: bio || null,
        }),
      })
        .then((res) => res.json().then((d) => ({ ok: res.ok, data: d })))
        .then(({ ok, data }) => {
          if (ok) {
            if (statusEl) {
              statusEl.textContent = "✓ Profile changes saved!";
              statusEl.classList.remove("u-hidden");
              setTimeout(() => { statusEl.classList.add("u-hidden"); }, 3000);
            }
            showAlert("Profile details updated successfully.", "success");
            loadUserProfile();
          } else {
            showAlert("Update failed: " + formatApiError(data, "Validation error"), "error");
          }
        })
        .catch((err) => {
          showAlert("Network error: " + err.message, "error");
        });
    });
  }

  // ── Theme Selection Cards ──────────────────────────────────────────────────
  function initThemeCards() {
    const currentTheme = localStorage.getItem("pg_theme") || "dark";
    const cards = [
      { id: "theme-card-obsidian", theme: "dark" },
      { id: "theme-card-platinum", theme: "light" },
      { id: "theme-card-system", theme: "system" },
    ];

    function applySelectedTheme(theme) {
      cards.forEach((c) => {
        const el = document.getElementById(c.id);
        if (el) {
          if (c.theme === theme) el.classList.add("active");
          else el.classList.remove("active");
        }
      });

      if (theme === "system") {
        const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
        document.documentElement.setAttribute("data-theme", prefersDark ? "dark" : "light");
      } else {
        document.documentElement.setAttribute("data-theme", theme);
      }
      localStorage.setItem("pg_theme", theme);
    }

    cards.forEach(({ id, theme }) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener("click", () => applySelectedTheme(theme));
      }
    });

    applySelectedTheme(currentTheme);
  }

  // ── Language Selection Grid & i18n Switching ───────────────────────────────
  function initLanguageSelection() {
    const enCard = document.getElementById("settings-lang-card-en");
    const bnCard = document.getElementById("settings-lang-card-bn");
    const enBtn = document.getElementById("settings-lang-en-btn");
    const bnBtn = document.getElementById("settings-lang-bn-btn");

    function switchLanguage(lang) {
      if (window.PromptGuardI18n && window.PromptGuardI18n.setLang) {
        window.PromptGuardI18n.setLang(lang);
      } else if (window.PG_I18N && window.PG_I18N.setLocale) {
        window.PG_I18N.setLocale(lang);
      } else {
        localStorage.setItem("pg_lang", lang);
      }

      if (enCard && bnCard) {
        if (lang === "bn") {
          bnCard.classList.add("active");
          enCard.classList.remove("active");
        } else {
          enCard.classList.add("active");
          bnCard.classList.remove("active");
        }
      }

      fetch("/api/auth/me", {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        credentials: "same-origin",
        body: JSON.stringify({ language_preference: lang }),
      }).catch(() => {});
    }

    if (enCard) enCard.addEventListener("click", () => switchLanguage("en"));
    if (bnCard) bnCard.addEventListener("click", () => switchLanguage("bn"));
    if (enBtn) enBtn.addEventListener("click", () => switchLanguage("en"));
    if (bnBtn) bnBtn.addEventListener("click", () => switchLanguage("bn"));
  }

  // ── Workspace Experience Pro Controls ──────────────────────────────────────
  function initWorkspaceControls() {
    const densitySelect = document.getElementById("settings-density-select");
    const landingSelect = document.getElementById("settings-landing-select");
    const a11yToggle = document.getElementById("settings-a11y-toggle");
    const saveBtn = document.getElementById("settings-appearance-save-btn");
    const statusEl = document.getElementById("settings-appearance-save-status");

    function saveAppearancePrefs() {
      const density = densitySelect ? densitySelect.value : "comfortable";
      const landing = landingSelect ? landingSelect.value : "overview";
      const reducedMotion = a11yToggle ? Boolean(a11yToggle.checked) : false;

      document.body.classList.toggle("pg-compact-density", density === "compact");

      const updatedPrefs = Object.assign({}, userPreferences, {
        density: density,
        landing_view: landing,
        reduced_motion: reducedMotion,
      });

      fetch("/api/auth/me", {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        credentials: "same-origin",
        body: JSON.stringify({ preferences_json: updatedPrefs }),
      })
        .then((res) => res.json())
        .then(() => {
          userPreferences = updatedPrefs;
          if (statusEl) {
            statusEl.textContent = "✓ Preferences saved!";
            statusEl.classList.remove("u-hidden");
            setTimeout(() => { statusEl.classList.add("u-hidden"); }, 3000);
          }
          showAlert("Appearance & Workspace preferences updated.", "success");
        })
        .catch((err) => {
          showAlert("Failed to save preferences: " + err.message, "error");
        });
    }

    if (saveBtn) saveBtn.addEventListener("click", saveAppearancePrefs);
    if (densitySelect) {
      densitySelect.addEventListener("change", () => {
        document.body.classList.toggle("pg-compact-density", densitySelect.value === "compact");
      });
    }
  }

  // ── AI Guardrails & Threat Policies ────────────────────────────────────────
  function initGuardrails() {
    const saveBtn = document.getElementById("settings-guardrails-save-btn");
    const statusEl = document.getElementById("settings-guardrails-save-status");

    if (!saveBtn) return;

    saveBtn.addEventListener("click", () => {
      const selectedRadio = document.querySelector('input[name="policy_mode"]:checked');
      const policyMode = selectedRadio ? selectedRadio.value : "sanitize";

      const notifToast = document.getElementById("notify-threat-toasts");
      const notifDevice = document.getElementById("notify-new-device");
      const notifRate = document.getElementById("notify-rate-limit");
      const notifDigest = document.getElementById("notify-weekly-digest");
      const retentionSelect = document.getElementById("settings-retention-select");

      const updatedPrefs = Object.assign({}, userPreferences, {
        policy_mode: policyMode,
        notify_threat_toasts: notifToast ? Boolean(notifToast.checked) : true,
        notify_new_device: notifDevice ? Boolean(notifDevice.checked) : true,
        notify_rate_limit: notifRate ? Boolean(notifRate.checked) : true,
        notify_weekly_digest: notifDigest ? Boolean(notifDigest.checked) : false,
        retention: retentionSelect ? retentionSelect.value : "7d",
      });

      fetch("/api/auth/me", {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        credentials: "same-origin",
        body: JSON.stringify({ preferences_json: updatedPrefs }),
      })
        .then((res) => res.json())
        .then(() => {
          userPreferences = updatedPrefs;
          if (statusEl) {
            statusEl.textContent = "✓ Guardrail preferences saved!";
            statusEl.classList.remove("u-hidden");
            setTimeout(() => { statusEl.classList.add("u-hidden"); }, 3000);
          }
          showAlert("AI Guardrail & Telemetry preferences saved successfully.", "success");
        })
        .catch((err) => {
          showAlert("Failed to save guardrail preferences: " + err.message, "error");
        });
    });
  }

  // ── Password Visibility Toggles ──────────────────────────────────────────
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
      const p1 = document.createElementNS(svgNS, "path");
      p1.setAttribute("d", "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z");
      const c1 = document.createElementNS(svgNS, "circle");
      c1.setAttribute("cx", "12");
      c1.setAttribute("cy", "12");
      c1.setAttribute("r", "3");
      svg.appendChild(p1);
      svg.appendChild(c1);
    }

    while (btn.firstChild) {
      btn.removeChild(btn.firstChild);
    }
    btn.appendChild(svg);
  }

  function initPasswordToggles() {
    const toggleBtns = document.querySelectorAll(".password-toggle-btn");
    toggleBtns.forEach((btn) => {
      renderEyeIcon(btn, false);

      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-target");
        let input = null;
        if (targetId) {
          input = document.getElementById(targetId);
        }
        if (!input) {
          const wrap = btn.closest(".password-input-wrap") || btn.parentElement;
          if (wrap) input = wrap.querySelector("input");
        }
        if (!input) return;

        const isPassword = input.type === "password";
        input.type = isPassword ? "text" : "password";
        btn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
        renderEyeIcon(btn, isPassword);
        input.focus();
      });
    });
  }

  // ── DOM Initialization ─────────────────────────────────────────────────────
  document.addEventListener("DOMContentLoaded", () => {
    initSettingsTabs();
    initAvatarStudio();
    initProfileForm();
    initThemeCards();
    initLanguageSelection();
    initWorkspaceControls();
    initPasswordChangeForm();
    initGuardrails();
    initPasswordToggles();
    loadUserProfile();
    loadActiveSessions();
    loadSecurityActivity();
    initLogoutAll();
    initTwoFactor();
    initDataExport();
    initAccountDeletion();
    initModalDismissals();
  });
})();
