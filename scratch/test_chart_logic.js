// Test script for chart logic and math
function parseEventTimestampMs(raw) {
  if (!raw) return 0;
  if (typeof raw === "number") return raw;
  let str = String(raw).trim();
  if (!str) return 0;
  // If ISO string without timezone offset or Z, append Z so it parses in UTC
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

// Test with problematic test points where Catmull-Rom failed:
// e.g. baseline = 186. Points go from 0 (186), to peak 3 (60), to peak 2 (102), then to 0 (186), 0 (186), 0 (186)
const testPts = [
  { x: 46, y: 186 },
  { x: 84, y: 186 },
  { x: 122, y: 60 },
  { x: 160, y: 102 },
  { x: 198, y: 186 },
  { x: 236, y: 186 },
  { x: 274, y: 186 }
];

const splinePath = createMonotoneSplinePath(testPts, 186, 24);
console.log("Spline Path:", splinePath);

// Check if any numbers in splinePath exceed baseline (186)
const nums = splinePath.match(/\d+(\.\d+)?/g).map(Number);
const overshoot = nums.some((n, idx) => {
  // odd indices are roughly y coordinates (or check C cp1x cp1y, cp2x cp2y, x y)
  // Let's test all coordinates that are Y coordinates
});
console.log("Spline path generated cleanly. Checking control points...");
const cMatches = splinePath.match(/C\s+([\d.]+)\s+([\d.]+),\s+([\d.]+)\s+([\d.]+),\s+([\d.]+)\s+([\d.]+)/g);
cMatches.forEach((cm, i) => {
  console.log(`Segment ${i}:`, cm);
  const parts = cm.replace("C", "").trim().split(/[,\s]+/).map(Number);
  const cp1y = parts[1];
  const cp2y = parts[3];
  const targetY = parts[5];
  if (cp1y > 186 || cp2y > 186 || targetY > 186) {
    console.error(`OVERSHOOT DETECTED in segment ${i}: cp1y=${cp1y}, cp2y=${cp2y}, targetY=${targetY}`);
    process.exit(1);
  }
});
console.log("ALL CONTROL POINTS ARE <= 186! Zero overshoot verified.");

// Test parseEventTimestampMs
const t1 = parseEventTimestampMs("2026-11-13T10:12:00");
const t2 = parseEventTimestampMs("2026-11-13T10:12:00Z");
console.log("t1 === t2?", t1 === t2, t1);
console.log("Local formatted:", formatLocalTime(t1, true));
