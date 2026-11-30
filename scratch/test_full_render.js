// Node.js mockup to verify DOM methods and math
const { JSDOM } = require("jsdom");
const dom = new JSDOM(`<!DOCTYPE html><html><body>
  <div id="def-chart-last-update"></div>
  <svg id="defense-activity-svg"></svg>
  <div id="def-chart-tooltip" hidden></div>
  <div id="def-detail-vol"></div>
  <div id="def-detail-vol-sub"></div>
  <div id="def-detail-peak"></div>
  <div id="def-detail-peak-sub"></div>
  <div id="def-detail-ratio"></div>
  <div id="def-detail-ratio-sub"></div>
  <div id="def-detail-span"></div>
  <div id="def-detail-span-sub"></div>
  <div id="def-strip-blocked-count"></div>
  <div id="def-strip-blocked-pct"></div>
  <div id="def-strip-blocked-peak"></div>
  <div id="def-strip-sanitized-count"></div>
  <div id="def-strip-sanitized-pct"></div>
  <div id="def-strip-sanitized-peak"></div>
  <div id="def-strip-monitored-count"></div>
  <div id="def-strip-monitored-pct"></div>
  <div id="def-strip-monitored-peak"></div>
  <div id="def-strip-allowed-count"></div>
  <div id="def-strip-allowed-pct"></div>
  <div id="def-strip-allowed-peak"></div>
</body></html>`);

global.window = dom.window;
global.document = dom.window.document;
global.defEventsCache = [
  { timestamp: "2026-11-13T10:05:00", action: "BLOCK", outcome: "DETECTED" },
  { timestamp: "2026-11-13T10:06:00", action: "BLOCK", outcome: "DETECTED" },
  { timestamp: "2026-11-13T10:07:00", action: "SANITIZE_AND_FORWARD" },
  { timestamp: "2026-11-13T10:08:00", action: "ALLOW", outcome: "BENIGN" }
];
global.defChartRange = "15m";

function parseEventTimestampMs(raw) {
  if (!raw) return 0;
  if (typeof raw === "number") return raw;
  let str = String(raw).trim();
  if (!str) return 0;
  if (str.length >= 19 && !str.endsWith("Z") && !/[+-]\d{2}:?\d{2}$/.test(str)) {
    str += "Z";
  }
  const t = new Date(str).getTime();
  return isNaN(t) ? 0 : t;
}

function formatLocalTime(dateOrMs, withSeconds) {
  const d = (dateOrMs instanceof Date) ? dateOrMs : new Date(dateOrMs || 0);
  if (isNaN(d.getTime())) return "--:--";
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  if (withSeconds) {
    const ss = String(d.getSeconds()).padStart(2, "0");
    return hh + ":" + mm + ":" + ss;
  }
  return hh + ":" + mm;
}

function createMonotoneSplinePath(pts, baselineY, topPad) {
  if (!pts || pts.length === 0) return "";
  const tPad = (topPad !== undefined) ? topPad : 0;
  const bLine = (baselineY !== undefined) ? baselineY : 200;
  if (pts.length === 1) {
    const y = Math.min(bLine, Math.max(tPad, pts[0].y));
    return "M " + pts[0].x.toFixed(1) + " " + y.toFixed(1);
  }
  if (pts.length === 2) {
    const y0 = Math.min(bLine, Math.max(tPad, pts[0].y));
    const y1 = Math.min(bLine, Math.max(tPad, pts[1].y));
    return "M " + pts[0].x.toFixed(1) + " " + y0.toFixed(1) + " L " + pts[1].x.toFixed(1) + " " + y1.toFixed(1);
  }

  const n = pts.length;
  const dx = new Array(n - 1);
  const dy = new Array(n - 1);
  const m = new Array(n - 1);

  for (let i = 0; i < n - 1; i++) {
    dx[i] = pts[i + 1].x - pts[i].x;
    dy[i] = pts[i + 1].y - pts[i].y;
    m[i] = dx[i] !== 0 ? dy[i] / dx[i] : 0;
  }

  const d = new Array(n);
  d[0] = m[0];
  for (let i = 1; i < n - 1; i++) {
    if (m[i - 1] * m[i] <= 0) {
      d[i] = 0;
    } else {
      d[i] = (m[i - 1] + m[i]) / 2;
    }
  }
  d[n - 1] = m[n - 2];

  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) {
      d[i] = 0;
      d[i + 1] = 0;
    } else {
      const alpha = d[i] / m[i];
      const beta = d[i + 1] / m[i];
      const s = alpha * alpha + beta * beta;
      if (s > 9) {
        const tau = 3 / Math.sqrt(s);
        d[i] = tau * alpha * m[i];
        d[i + 1] = tau * beta * m[i];
      }
    }
  }

  const p0y = Math.min(bLine, Math.max(tPad, pts[0].y));
  let path = "M " + pts[0].x.toFixed(1) + " " + p0y.toFixed(1);

  for (let i = 0; i < n - 1; i++) {
    const x0 = pts[i].x;
    const y0 = pts[i].y;
    const x1 = pts[i + 1].x;
    const y1 = pts[i + 1].y;

    const bothAtZero = (Math.abs(y0 - bLine) < 0.05 && Math.abs(y1 - bLine) < 0.05);

    if (bothAtZero) {
      path += " L " + x1.toFixed(1) + " " + bLine.toFixed(1);
    } else {
      const deltaX = dx[i];
      const cp1x = x0 + deltaX / 3;
      let cp1y = y0 + d[i] * (deltaX / 3);
      const cp2x = x1 - deltaX / 3;
      let cp2y = y1 - d[i + 1] * (deltaX / 3);

      cp1y = Math.min(bLine, Math.max(tPad, cp1y));
      cp2y = Math.min(bLine, Math.max(tPad, cp2y));
      const targetY = Math.min(bLine, Math.max(tPad, y1));

      path += " C " + cp1x.toFixed(1) + " " + cp1y.toFixed(1) + ", " +
                      cp2x.toFixed(1) + " " + cp2y.toFixed(1) + ", " +
                      x1.toFixed(1) + " " + targetY.toFixed(1);
    }
  }

  return path;
}

function createAreaPath(pts, baselineY, topPad) {
  if (!pts || pts.length === 0) return "";
  const bLine = (baselineY !== undefined) ? baselineY : 200;
  const spline = createMonotoneSplinePath(pts, bLine, topPad);
  const first = pts[0];
  const last = pts[pts.length - 1];
  return spline + " L " + last.x.toFixed(1) + " " + bLine.toFixed(1) +
                  " L " + first.x.toFixed(1) + " " + bLine.toFixed(1) + " Z";
}

let defChartClockTimer = null;
function startDefenseClock() {
  if (defChartClockTimer) clearInterval(defChartClockTimer);
  defChartClockTimer = setInterval(function () {
    const el = document.getElementById("def-chart-last-update");
    if (el) {
      el.textContent = "● LIVE " + formatLocalTime(new Date(), true);
    }
  }, 1000);
}

function renderDefenseActivityChart(range) {
  const activeRange = range || defChartRange || "15m";
  const svg = document.getElementById("defense-activity-svg");
  const tooltip = document.getElementById("def-chart-tooltip");
  const lastUpdate = document.getElementById("def-chart-last-update");
  if (!svg) return;

  if (lastUpdate) {
    lastUpdate.textContent = "● LIVE " + formatLocalTime(new Date(), true);
  }

  const W = 600;
  const H = 220;
  const padL = 46;
  const padR = 20;
  const padT = 24;
  const padB = 34;
  const chartW = W - padL - padR;
  const chartH = H - padT - padB;
  const baselineY = padT + chartH;

  let bucketCount = 15;
  let bucketDuration = 60000;
  let labelMode = "minute";

  if (activeRange === "1m") {
    bucketCount = 12;
    bucketDuration = 5000;
    labelMode = "second";
  } else if (activeRange === "5m") {
    bucketCount = 10;
    bucketDuration = 30000;
    labelMode = "second";
  } else if (activeRange === "15m") {
    bucketCount = 15;
    bucketDuration = 60000;
    labelMode = "minute";
  } else if (activeRange === "1h") {
    bucketCount = 12;
    bucketDuration = 300000;
    labelMode = "minute";
  } else if (activeRange === "6h") {
    bucketCount = 12;
    bucketDuration = 1800000;
    labelMode = "hour";
  } else if (activeRange === "24h") {
    bucketCount = 12;
    bucketDuration = 7200000;
    labelMode = "hour";
  }

  const now = Date.now();
  const totalSpan = bucketCount * bucketDuration;
  const startTime = now - totalSpan;
  const stepX = bucketCount > 1 ? chartW / (bucketCount - 1) : chartW;

  const buckets = [];
  for (let i = 0; i < bucketCount; i++) {
    const bStart = startTime + i * bucketDuration;
    const bEnd = bStart + bucketDuration;
    const d = new Date(bStart);
    let lbl = formatLocalTime(d, false);
    if (labelMode === "second") {
      lbl = formatLocalTime(d, true).substring(3);
    }
    buckets.push({
      index: i,
      start: bStart,
      end: bEnd,
      x: padL + i * stepX,
      label: lbl,
      fullLabel: formatLocalTime(d, true),
      blocked: 0,
      sanitized: 0,
      monitored: 0,
      allowed: 0,
      total: 0
    });
  }

  const allEvents = [];
  if (defEventsCache && defEventsCache.length) {
    allEvents.push.apply(allEvents, defEventsCache);
  }
  if (window.PromptGuardTelemetry && window.PromptGuardTelemetry.scanHistory) {
    window.PromptGuardTelemetry.scanHistory.forEach(function (h) {
      allEvents.push(h);
    });
  }

  allEvents.forEach(function (ev) {
    if (!ev) return;
    const t = parseEventTimestampMs(ev.timestamp);
    if (t >= startTime && t <= now + 5000) {
      const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((t - startTime) / bucketDuration)));
      const b = buckets[idx];
      const act = String(ev.defense_action || ev.action || ev.verdict || ev.outcome || "").toUpperCase();
      if (act.includes("BLOCK") || act === "DETECTED") {
        b.blocked++;
      } else if (act.includes("SANITIZE")) {
        b.sanitized++;
      } else if (act.includes("MONITOR") || act === "REVIEW") {
        b.monitored++;
      } else {
        b.allowed++;
      }
      b.total++;
    }
  });

  let maxCount = 0;
  buckets.forEach(function (b) {
    if (b.total > maxCount) maxCount = b.total;
    if (b.blocked > maxCount) maxCount = b.blocked;
    if (b.allowed > maxCount) maxCount = b.allowed;
    if (b.sanitized > maxCount) maxCount = b.sanitized;
    if (b.monitored > maxCount) maxCount = b.monitored;
  });

  const numGrid = 4;
  const candidateSteps = [1, 2, 3, 4, 5, 10, 15, 20, 25, 50, 100];
  let stepSize = candidateSteps[0];
  for (let s = 0; s < candidateSteps.length; s++) {
    if (candidateSteps[s] * numGrid >= Math.max(1, maxCount)) {
      stepSize = candidateSteps[s];
      break;
    }
  }
  const maxVal = stepSize * numGrid;

  const ptsBlocked = [];
  const ptsSanitized = [];
  const ptsMonitored = [];
  const ptsAllowed = [];

  let peakBlocked = 0;
  let peakBlockedTime = "--:--";
  let peakSanitized = 0;
  let peakMonitored = 0;
  let peakAllowed = 0;

  buckets.forEach(function (b) {
    if (b.blocked > peakBlocked) {
      peakBlocked = b.blocked;
      peakBlockedTime = b.label;
    }
    if (b.sanitized > peakSanitized) peakSanitized = b.sanitized;
    if (b.monitored > peakMonitored) peakMonitored = b.monitored;
    if (b.allowed > peakAllowed) peakAllowed = b.allowed;

    const blkY = baselineY - (Math.min(maxVal, b.blocked) / maxVal) * chartH;
    const sanY = baselineY - (Math.min(maxVal, b.sanitized) / maxVal) * chartH;
    const monY = baselineY - (Math.min(maxVal, b.monitored) / maxVal) * chartH;
    const alwY = baselineY - (Math.min(maxVal, b.allowed) / maxVal) * chartH;

    ptsBlocked.push({ x: b.x, y: blkY });
    ptsSanitized.push({ x: b.x, y: sanY });
    ptsMonitored.push({ x: b.x, y: monY });
    ptsAllowed.push({ x: b.x, y: alwY });
  });

  svg.replaceChildren();

  const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
  function makeGrad(id, color, op) {
    const g = document.createElementNS("http://www.w3.org/2000/svg", "linearGradient");
    g.setAttribute("id", id);
    g.setAttribute("x1", "0");
    g.setAttribute("y1", "0");
    g.setAttribute("x2", "0");
    g.setAttribute("y2", "1");
    const s1 = document.createElementNS("http://www.w3.org/2000/svg", "stop");
    s1.setAttribute("offset", "0%");
    s1.setAttribute("stop-color", color);
    s1.setAttribute("stop-opacity", String(op));
    const s2 = document.createElementNS("http://www.w3.org/2000/svg", "stop");
    s2.setAttribute("offset", "100%");
    s2.setAttribute("stop-color", color);
    s2.setAttribute("stop-opacity", "0.0");
    g.appendChild(s1);
    g.appendChild(s2);
    defs.appendChild(g);
  }
  makeGrad("grad-def-blocked", "#ef4444", 0.35);
  makeGrad("grad-def-sanitized", "#10b981", 0.28);
  makeGrad("grad-def-monitored", "#f59e0b", 0.22);
  makeGrad("grad-def-allowed", "#06b6d4", 0.22);
  svg.appendChild(defs);

  // Background volume bars (hybrid visualization)
  const barW = Math.max(4, Math.min(18, stepX * 0.42));
  buckets.forEach(function (b) {
    if (b.total > 0) {
      const bH = (Math.min(maxVal, b.total) / maxVal) * chartH;
      const bY = baselineY - bH;
      const bgBar = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      bgBar.setAttribute("x", (b.x - barW / 2).toFixed(1));
      bgBar.setAttribute("y", bY.toFixed(1));
      bgBar.setAttribute("width", barW.toFixed(1));
      bgBar.setAttribute("height", Math.max(2, bH).toFixed(1));
      bgBar.setAttribute("fill", b.blocked > 0 ? "rgba(239, 68, 68, 0.12)" : "rgba(148, 163, 184, 0.08)");
      bgBar.setAttribute("rx", "2");
      svg.appendChild(bgBar);
    }
  });

  // Gridlines & Clean Integer Steps
  for (let i = 0; i <= numGrid; i++) {
    const y = padT + (chartH / numGrid) * i;
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", String(padL));
    line.setAttribute("y1", String(y));
    line.setAttribute("x2", String(W - padR));
    line.setAttribute("y2", String(y));
    line.setAttribute("stroke", i === numGrid ? "rgba(71, 85, 105, 0.7)" : "rgba(30, 41, 59, 0.7)");
    line.setAttribute("stroke-width", "1");
    if (i < numGrid) line.setAttribute("stroke-dasharray", "3 3");
    svg.appendChild(line);

    const gridVal = stepSize * (numGrid - i);
    const yTxt = document.createElementNS("http://www.w3.org/2000/svg", "text");
    yTxt.setAttribute("x", String(padL - 8));
    yTxt.setAttribute("y", String(y + 3.5));
    yTxt.setAttribute("fill", "#64748b");
    yTxt.setAttribute("font-size", "10");
    yTxt.setAttribute("font-family", "var(--font-mono)");
    yTxt.setAttribute("text-anchor", "end");
    yTxt.textContent = String(gridVal);
    svg.appendChild(yTxt);
  }

  // Y-axis label
  const yAxisLabel = document.createElementNS("http://www.w3.org/2000/svg", "text");
  yAxisLabel.setAttribute("x", String(padL - 6));
  yAxisLabel.setAttribute("y", String(padT - 10));
  yAxisLabel.setAttribute("fill", "#64748b");
  yAxisLabel.setAttribute("font-size", "8.5");
  yAxisLabel.setAttribute("font-weight", "600");
  yAxisLabel.setAttribute("font-family", "var(--font-mono)");
  yAxisLabel.setAttribute("text-anchor", "end");
  yAxisLabel.textContent = "EVENTS";
  svg.appendChild(yAxisLabel);

  // X-axis labels
  const labelInterval = Math.max(1, Math.floor(bucketCount / 6));
  buckets.forEach(function (b, idx) {
    if (idx % labelInterval === 0 || idx === bucketCount - 1) {
      const xTxt = document.createElementNS("http://www.w3.org/2000/svg", "text");
      xTxt.setAttribute("x", b.x.toFixed(1));
      xTxt.setAttribute("y", String(H - 12));
      xTxt.setAttribute("fill", "#64748b");
      xTxt.setAttribute("font-size", "9");
      xTxt.setAttribute("font-family", "var(--font-mono)");
      xTxt.setAttribute("text-anchor", "middle");
      xTxt.textContent = b.label;
      svg.appendChild(xTxt);
    }
  });

  // Step 1: Render ALL Area Fills FIRST (so no lines or dots are obscured)
  function renderArea(pts, gradId) {
    const areaD = createAreaPath(pts, baselineY, padT);
    if (areaD) {
      const area = document.createElementNS("http://www.w3.org/2000/svg", "path");
      area.setAttribute("d", areaD);
      area.setAttribute("fill", "url(#" + gradId + ")");
      area.setAttribute("class", "def-chart-area");
      svg.appendChild(area);
    }
  }

  renderArea(ptsAllowed, "grad-def-allowed");
  renderArea(ptsMonitored, "grad-def-monitored");
  renderArea(ptsSanitized, "grad-def-sanitized");
  renderArea(ptsBlocked, "grad-def-blocked");

  // Step 2: Render Stroke Lines ON TOP of Area Fills
  function renderStrokeLine(pts, strokeColor, width, dashPattern) {
    const splineD = createMonotoneSplinePath(pts, baselineY, padT);
    if (splineD) {
      const line = document.createElementNS("http://www.w3.org/2000/svg", "path");
      line.setAttribute("d", splineD);
      line.setAttribute("fill", "none");
      line.setAttribute("stroke", strokeColor);
      line.setAttribute("stroke-width", String(width || 2));
      if (dashPattern) line.setAttribute("stroke-dasharray", dashPattern);
      line.setAttribute("class", "def-chart-spline");
      svg.appendChild(line);
    }
  }

  renderStrokeLine(ptsAllowed, "#06b6d4", 2.0);
  renderStrokeLine(ptsMonitored, "#f59e0b", 2.0, "4 3");
  renderStrokeLine(ptsSanitized, "#10b981", 2.0, "6 3 2 3");
  renderStrokeLine(ptsBlocked, "#ef4444", 2.5);

  // Step 3: Render Nodes ON TOP of Lines
  function renderNodes(pts, prop, color, shape) {
    pts.forEach(function (p, idx) {
      const val = buckets[idx][prop];
      const isLatest = (idx === bucketCount - 1);
      if (val > 0 || isLatest) {
        if (shape === "diamond") {
          const dSize = val > 0 ? 3.5 : 2;
          const poly = document.createElementNS("http://www.w3.org/2000/svg", "polygon");
          const px = p.x, py = p.y;
          poly.setAttribute("points",
            px + "," + (py - dSize) + " " +
            (px + dSize) + "," + py + " " +
            px + "," + (py + dSize) + " " +
            (px - dSize) + "," + py
          );
          poly.setAttribute("fill", val > 0 ? color : "#475569");
          poly.setAttribute("stroke", "#0f172a");
          poly.setAttribute("stroke-width", "1");
          svg.appendChild(poly);
        } else {
          if (val > 0) {
            const glow = document.createElementNS("http://www.w3.org/2000/svg", "circle");
            glow.setAttribute("cx", p.x.toFixed(1));
            glow.setAttribute("cy", p.y.toFixed(1));
            glow.setAttribute("r", "5.5");
            glow.setAttribute("fill", "none");
            glow.setAttribute("stroke", color);
            glow.setAttribute("stroke-width", "1.5");
            glow.setAttribute("opacity", "0.45");
            glow.setAttribute("class", "def-node-glow");
            svg.appendChild(glow);
          }
          const dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
          dot.setAttribute("cx", p.x.toFixed(1));
          dot.setAttribute("cy", p.y.toFixed(1));
          dot.setAttribute("r", val > 0 ? "3.2" : "2");
          dot.setAttribute("fill", val > 0 ? color : "#475569");
          dot.setAttribute("stroke", "#0f172a");
          dot.setAttribute("stroke-width", "1");
          svg.appendChild(dot);
        }
      }
    });
  }

  renderNodes(ptsAllowed, "allowed", "#06b6d4", "circle");
  renderNodes(ptsMonitored, "monitored", "#f59e0b", "circle");
  renderNodes(ptsSanitized, "sanitized", "#10b981", "diamond");
  renderNodes(ptsBlocked, "blocked", "#ef4444", "circle");

  // Step 4: Direct Data-Point Value Labels for non-zero Blocked events
  ptsBlocked.forEach(function (p, idx) {
    const val = buckets[idx].blocked;
    if (val > 0) {
      const isPeak = (val === peakBlocked && peakBlocked > 0);
      const badgeG = document.createElementNS("http://www.w3.org/2000/svg", "g");
      const badgeText = isPeak && bucketCount <= 15 ? val + " BLK" : String(val);
      const textW = badgeText.length * 5.8 + 8;
      const badgeH = 14;
      const bX = Math.max(padL, Math.min(W - padR - textW, p.x - textW / 2));
      const bY = Math.max(padT - 6, p.y - 18);

      const bgRect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      bgRect.setAttribute("x", bX.toFixed(1));
      bgRect.setAttribute("y", bY.toFixed(1));
      bgRect.setAttribute("width", textW.toFixed(1));
      bgRect.setAttribute("height", String(badgeH));
      bgRect.setAttribute("rx", "3");
      bgRect.setAttribute("fill", isPeak ? "#ef4444" : "#1e293b");
      bgRect.setAttribute("stroke", isPeak ? "#fca5a5" : "#ef4444");
      bgRect.setAttribute("stroke-width", "0.8");
      badgeG.appendChild(bgRect);

      const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
      txt.setAttribute("x", (bX + textW / 2).toFixed(1));
      txt.setAttribute("y", (bY + 10).toFixed(1));
      txt.setAttribute("fill", isPeak ? "#ffffff" : "#fca5a5");
      txt.setAttribute("font-size", "8.5");
      txt.setAttribute("font-weight", "700");
      txt.setAttribute("font-family", "var(--font-mono)");
      txt.setAttribute("text-anchor", "middle");
      txt.textContent = badgeText;
      badgeG.appendChild(txt);

      svg.appendChild(badgeG);
    }
  });

  // Crosshair & Hover Overlay
  const crosshair = document.createElementNS("http://www.w3.org/2000/svg", "line");
  crosshair.setAttribute("x1", "0");
  crosshair.setAttribute("y1", String(padT));
  crosshair.setAttribute("x2", "0");
  crosshair.setAttribute("y2", String(baselineY));
  crosshair.setAttribute("class", "def-crosshair-line");
  crosshair.style.opacity = "0";
  svg.appendChild(crosshair);

  const overlay = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  overlay.setAttribute("x", String(padL));
  overlay.setAttribute("y", String(padT));
  overlay.setAttribute("width", String(chartW));
  overlay.setAttribute("height", String(chartH));
  overlay.setAttribute("fill", "transparent");
  overlay.style.cursor = "crosshair";

  overlay.addEventListener("mousemove", function (e) {
    const rect = svg.getBoundingClientRect();
    const mouseSvgX = (e.clientX - rect.left) * (W / rect.width);
    const relX = mouseSvgX - padL;
    const idx = Math.max(0, Math.min(bucketCount - 1, Math.round(relX / stepX)));
    const b = buckets[idx];

    crosshair.setAttribute("x1", b.x.toFixed(1));
    crosshair.setAttribute("x2", b.x.toFixed(1));
    crosshair.style.opacity = "1";

    if (tooltip) {
      tooltip.replaceChildren();
      const dHeader = document.createElement("div");
      dHeader.style.fontWeight = "700";
      dHeader.style.marginBottom = "4px";
      dHeader.style.fontSize = "11px";
      dHeader.style.color = "#f8fafc";
      dHeader.textContent = "Time: " + (b.fullLabel || b.label);
      tooltip.appendChild(dHeader);

      function addTipRow(label, count, color) {
        const row = document.createElement("div");
        row.style.display = "flex";
        row.style.justifyContent = "space-between";
        row.style.gap = "12px";
        row.style.fontSize = "11px";
        row.style.lineHeight = "1.3";
        row.style.color = color;
        const lSpan = document.createElement("span");
        lSpan.textContent = label + ":";
        const vSpan = document.createElement("span");
        vSpan.style.fontWeight = "700";
        vSpan.style.fontFamily = "var(--font-mono)";
        vSpan.textContent = String(count);
        row.appendChild(lSpan);
        row.appendChild(vSpan);
        tooltip.appendChild(row);
      }

      addTipRow("Blocked", b.blocked, "#f87171");
      addTipRow("Sanitized", b.sanitized, "#34d399");
      addTipRow("Monitored", b.monitored, "#fbbf24");
      addTipRow("Allowed", b.allowed, "#38bdf8");
      addTipRow("Bucket Total", b.total, "#94a3b8");

      tooltip.hidden = false;
      const ttLeft = Math.min(W - 130, Math.max(10, b.x - 65));
      tooltip.style.left = ttLeft + "px";
      tooltip.style.top = "20px";
    }
  });

  overlay.addEventListener("mouseleave", function () {
    crosshair.style.opacity = "0";
    if (tooltip) tooltip.hidden = true;
  });

  svg.appendChild(overlay);

  // Compute Single-Source-of-Truth Window Metrics
  let winBlocked = 0, winSanitized = 0, winMonitored = 0, winAllowed = 0;
  buckets.forEach(function (b) {
    winBlocked += b.blocked;
    winSanitized += b.sanitized;
    winMonitored += b.monitored;
    winAllowed += b.allowed;
  });
  const winTotal = winBlocked + winSanitized + winMonitored + winAllowed;
  const minutesInSpan = Math.max(0.1, totalSpan / 60000);
  const ratePerMin = (winTotal / minutesInSpan).toFixed(2);
  const mitigationCount = winBlocked + winSanitized;
  const mitigationPct = winTotal > 0 ? ((mitigationCount / winTotal) * 100).toFixed(1) + "%" : "100.0%";

  // Update 4-Column Telemetry Detail Strip
  const dVol = document.getElementById("def-detail-vol");
  const dPeak = document.getElementById("def-detail-peak");
  const dRatio = document.getElementById("def-detail-ratio");
  const dRatioSub = document.getElementById("def-detail-ratio-sub");
  const dSpan = document.getElementById("def-detail-span");
  const dSpanSub = document.getElementById("def-detail-span-sub");

  if (dVol) {
    dVol.replaceChildren();
    const vText = document.createTextNode(winTotal + " Events ");
    const rSpan = document.createElement("span");
    rSpan.className = "def-detail-rate";
    rSpan.textContent = "• " + ratePerMin + "/min";
    dVol.appendChild(vText);
    dVol.appendChild(rSpan);
  }
  if (dPeak) {
    if (peakBlocked > 0) {
      dPeak.textContent = "Peak: " + peakBlocked + " Blocked @ " + peakBlockedTime;
      dPeak.style.color = "#f87171";
    } else {
      dPeak.textContent = "Peak: 0 (No Threats)";
      dPeak.style.color = "#94a3b8";
    }
  }
  if (dRatio) {
    dRatio.textContent = mitigationPct + " Mitigated";
    dRatio.style.color = mitigationCount > 0 ? "#34d399" : "#94a3b8";
  }
  if (dRatioSub) {
    dRatioSub.textContent = winBlocked + " Blocked • " + winSanitized + " Sanitized";
  }
  if (dSpan) {
    const firstLbl = buckets[0].label;
    const lastLbl = buckets[buckets.length - 1].label;
    dSpan.textContent = firstLbl + " – " + lastLbl + " Local";
  }
  if (dSpanSub) {
    dSpanSub.textContent = activeRange + " Window • Local Time";
  }

  // Update 4-Card Legend Breakdown Strip
  const sBCount = document.getElementById("def-strip-blocked-count");
  const sBPct = document.getElementById("def-strip-blocked-pct");
  const sBPeak = document.getElementById("def-strip-blocked-peak");
  const sSCount = document.getElementById("def-strip-sanitized-count");
  const sSPct = document.getElementById("def-strip-sanitized-pct");
  const sSPeak = document.getElementById("def-strip-sanitized-peak");
  const sMCount = document.getElementById("def-strip-monitored-count");
  const sMPct = document.getElementById("def-strip-monitored-pct");
  const sMPeak = document.getElementById("def-strip-monitored-peak");
  const sACount = document.getElementById("def-strip-allowed-count");
  const sAPct = document.getElementById("def-strip-allowed-pct");
  const sAPeak = document.getElementById("def-strip-allowed-peak");

  if (sBCount) sBCount.textContent = String(winBlocked);
  if (sBPct) sBPct.textContent = winTotal > 0 ? ((winBlocked / winTotal) * 100).toFixed(1) + "%" : "0.0%";
  if (sBPeak) sBPeak.textContent = peakBlocked + " pk";

  if (sSCount) sSCount.textContent = String(winSanitized);
  if (sSPct) sSPct.textContent = winTotal > 0 ? ((winSanitized / winTotal) * 100).toFixed(1) + "%" : "0.0%";
  if (sSPeak) sSPeak.textContent = peakSanitized + " pk";

  if (sMCount) sMCount.textContent = String(winMonitored);
  if (sMPct) sMPct.textContent = winTotal > 0 ? ((winMonitored / winTotal) * 100).toFixed(1) + "%" : "0.0%";
  if (sMPeak) sMPeak.textContent = peakMonitored + " pk";

  if (sACount) sACount.textContent = String(winAllowed);
  if (sAPct) sAPct.textContent = winTotal > 0 ? ((winAllowed / winTotal) * 100).toFixed(1) + "%" : "0.0%";
  if (sAPeak) sAPeak.textContent = peakAllowed + " pk";
}

renderDefenseActivityChart("15m");
console.log("Render completed successfully!");
console.log("Detail Vol:", document.getElementById("def-detail-vol").textContent);
console.log("Detail Peak:", document.getElementById("def-detail-peak").textContent);
console.log("Detail Ratio:", document.getElementById("def-detail-ratio").textContent);
console.log("Detail Span:", document.getElementById("def-detail-span").textContent);
console.log("Blocked Legend:", document.getElementById("def-strip-blocked-count").textContent, document.getElementById("def-strip-blocked-pct").textContent, document.getElementById("def-strip-blocked-peak").textContent);
console.log("SVG children count:", document.getElementById("defense-activity-svg").children.length);

