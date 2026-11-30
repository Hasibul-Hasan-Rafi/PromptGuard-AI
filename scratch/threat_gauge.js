function updateThreatRiskGauge(payload) {
      var needleGroup = document.getElementById("threat-gauge-needle-group");
      var needleLine = document.getElementById("threat-gauge-needle-line");
      var needlePoly = document.getElementById("threat-gauge-needle-poly");
      var needleTip = document.getElementById("threat-gauge-needle-tip");
      var pivotOuter = document.getElementById("threat-gauge-pivot-outer");
      var pivotInner = document.getElementById("threat-gauge-pivot-inner");
      var scoreVal = document.getElementById("threat-gauge-score-val");
      var scoreDenom = document.getElementById("threat-gauge-score-denom");
      var tierBadge = document.getElementById("threat-gauge-tier-badge");
      var note = document.getElementById("threat-gauge-note");
      var catVal = document.getElementById("threat-gauge-category");
      var confVal = document.getElementById("threat-gauge-confidence");
      if (!needleGroup || !scoreVal || !tierBadge || !note) return;

      function setNeedleGeometry(targetScore, color, tipColor) {
        var cx = 140;
        var cy = 140;
        var L = 98;
        var clamped = Math.max(0, Math.min(100, targetScore));
        var phi = (clamped / 100) * Math.PI;
        var cosPhi = Math.cos(phi);
        var sinPhi = Math.sin(phi);

        var tipX = cx - L * cosPhi;
        var tipY = cy - L * sinPhi;

        var halfBase = 3.5;
        var b1x = cx + halfBase * sinPhi;
        var b1y = cy - halfBase * cosPhi;
        var b2x = cx - halfBase * sinPhi;
        var b2y = cy + halfBase * cosPhi;

        var polyPoints = b1x.toFixed(1) + "," + b1y.toFixed(1) + " " +
                         tipX.toFixed(1) + "," + tipY.toFixed(1) + " " +
                         b2x.toFixed(1) + "," + b2y.toFixed(1);

        if (needlePoly) {
          needlePoly.setAttribute("points", polyPoints);
          needlePoly.setAttribute("fill", color);
          needlePoly.setAttribute("stroke", color);
        }
        if (needleLine) {
          needleLine.setAttribute("x1", cx.toString());
          needleLine.setAttribute("y1", cy.toString());
          needleLine.setAttribute("x2", tipX.toFixed(1));
          needleLine.setAttribute("y2", tipY.toFixed(1));
          needleLine.setAttribute("stroke", color);
        }
        if (needleTip) {
          needleTip.setAttribute("cx", tipX.toFixed(1));
          needleTip.setAttribute("cy", tipY.toFixed(1));
          needleTip.setAttribute("r", "3");
          needleTip.setAttribute("fill", tipColor || color);
        }
        if (pivotOuter) {
          pivotOuter.setAttribute("stroke", color);
        }
        if (pivotInner) {
          pivotInner.setAttribute("fill", color);
        }

        needleGroup.removeAttribute("transform");
        needleGroup.style.transform = "none";
        needleGroup.style.opacity = "1";
      }

      if (!payload) {
        if (needlePoly) needlePoly.setAttribute("points", "140,140 140,140 140,140");
        if (needleLine) {
          needleLine.setAttribute("x1", "140");
          needleLine.setAttribute("y1", "140");
          needleLine.setAttribute("x2", "140");
          needleLine.setAttribute("y2", "140");
          needleLine.setAttribute("stroke", "#64748b");
        }
        if (needleTip) {
          needleTip.setAttribute("cx", "140");
          needleTip.setAttribute("cy", "140");
          needleTip.setAttribute("r", "0");
        }
        if (pivotOuter) pivotOuter.setAttribute("stroke", "#64748b");
        if (pivotInner) pivotInner.setAttribute("fill", "#64748b");
        needleGroup.removeAttribute("transform");
        needleGroup.style.transform = "none";
        needleGroup.style.opacity = "0.2";

        scoreVal.textContent = "--";
        if (scoreDenom) scoreDenom.textContent = "/ 100";
        tierBadge.textContent = "AWAITING EVALUATION";
        tierBadge.className = "gauge-tier-badge tier-neutral";
        note.textContent = "Enter prompt text in the Detection Center and click \"Analyze text\" to calculate risk score and position indicator.";
        if (catVal) catVal.textContent = "Awaiting input";
        if (confVal) confVal.textContent = "Awaiting input";
        return;
      }

      var continuousScore = null;
      if (payload.risk_score !== undefined && payload.risk_score !== null) {
        continuousScore = Number(payload.risk_score);
      } else if (payload.evidence && payload.evidence.explanation && payload.evidence.explanation.risk_score !== undefi