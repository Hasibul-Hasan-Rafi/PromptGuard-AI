with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    content = f.read()

# Fix 1: Orphaned block
bad_block = """    }rBadge.style.background = "rgba(16,185,129,0.15)";
            safetyTierBadge.style.color = "#34d399";
            safetyTierBadge.style.borderColor = "rgba(16,185,129,0.4)";
          } else if (safetyScore >= 75) {
            safetyTierBadge.textContent = "DEFENSES ACTIVE (PARTIALLY DEGRADED)";
            safetyTierBadge.className = "gauge-tier-badge tier-medium";
            safetyTierBadge.style.background = "rgba(6,182,212,0.15)";
            safetyTierBadge.style.color = "#38bdf8";
            safetyTierBadge.style.borderColor = "rgba(6,182,212,0.4)";
          } else if (safetyScore >= 25) {
            safetyTierBadge.textContent = "DEFENSES RESTRICTED / DEGRADED";
            safetyTierBadge.className = "gauge-tier-badge tier-high";
            safetyTierBadge.style.background = "rgba(245,158,11,0.15)";
            safetyTierBadge.style.color = "#fbbf24";
            safetyTierBadge.style.borderColor = "rgba(245,158,11,0.4)";
          } else {
            safetyTierBadge.textContent = "DEFENSES OFFLINE / CRITICAL";
            safetyTierBadge.className = "gauge-tier-badge tier-critical";
            safetyTierBadge.style.background = "rgba(239,68,68,0.15)";
            safetyTierBadge.style.color = "#f87171";
            safetyTierBadge.style.borderColor = "rgba(239,68,68,0.4)";
          }
        }
        if (safetyNote) {
          safetyNote.textContent = "System safety score reflects local defense pipeline readiness (" + safetyScore + " / 100), active rule enforcement, and fail-closed rate limiting. It evaluates defensive infrastructure health, NOT prompt safety.";
        }
      } catch {
        if (overallBadge) overallBadge.className = "posture-overall-badge degraded";
        if (overallText) overallText.textContent = "SYSTEM STATUS UNKNOWN (CONNECTIVITY ERROR)";
        if (safetyNeedle) safetyNeedle.setAttribute("transform", "rotate(-90 140 140)");
        if (safetyScoreVal) safetyScoreVal.textContent = "--";
        if (safetyTierBadge) {
          safetyTierBadge.textContent = "SYSTEM STATUS UNKNOWN";
          safetyTierBadge.className = "gauge-tier-badge tier-critical";
        }
        if (safetyNote) {
          safetyNote.textContent = "Unable to connect to /ready endpoint. Defensive posture cannot be verified.";
        }
      }
    }"""

# Fix 2: document.getElementBd
bad_btn = 'const btnRefThreats = document.getElementBd("btn-refresh-threats"); (btnRefThreats) {'
good_btn = """const btnRefThreats = document.getElementById("btn-refresh-threats");
    if (btnRefThreats) {"""

# Test normalization
norm_content = content.replace("\r\n", "\n")
norm_bad_block = bad_block.replace("\r\n", "\n")
norm_bad_btn = bad_btn.replace("\r\n", "\n")
norm_good_btn = good_btn.replace("\r\n", "\n")

print("Found bad_block?", norm_bad_block in norm_content)
print("Found bad_btn?", norm_bad_btn in norm_content)

if norm_bad_block in norm_content and norm_bad_btn in norm_content:
    new_norm = norm_content.replace(norm_bad_block, "    }")
    new_norm = new_norm.replace(norm_bad_btn, norm_good_btn)
    
    # Preserve original line endings (CRLF if original had it)
    if "\r\n" in content:
        final_content = new_norm.replace("\n", "\r\n")
    else:
        final_content = new_norm
        
    with open("backend/templates/index.html", "w", encoding="utf-8") as f:
        f.write(final_content)
    print("SUCCESSFULLY APPLIED BOTH FIXES TO backend/templates/index.html!")
else:
    print("ERROR: One or more targets not found!")

