/**
 * PromptGuard AI — Accessible Toast Notification System
 *
 * Implements WCAG AA status announcements via aria-live="polite".
 * Strictly ZERO .innerHTML — exclusively DOM API.
 */

function showToast(message, type = "info", durationMs = 3500) {
  let container = document.getElementById("pg-toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "pg-toast-container";
    container.className = "pg-toast-container";
    container.setAttribute("aria-live", "polite");
    container.setAttribute("role", "status");
    document.body.appendChild(container);
  }

  const toast = document.createElement("div");
  toast.className = `pg-toast pg-toast-${type}`;

  const iconSpan = document.createElement("span");
  iconSpan.setAttribute("aria-hidden", "true");
  if (type === "success") {
    iconSpan.textContent = "✓";
  } else if (type === "error") {
    iconSpan.textContent = "✕";
  } else {
    iconSpan.textContent = "ℹ";
  }

  const msgSpan = document.createElement("span");
  msgSpan.textContent = message;

  toast.appendChild(iconSpan);
  toast.appendChild(msgSpan);
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateY(8px)";
    toast.style.transition = "all 0.25s ease";
    setTimeout(() => {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 250);
  }, durationMs);
}
