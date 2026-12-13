(() => {
  // Live UTC clock in the topbar
  const clock = document.getElementById("utc-clock");
  if (clock) {
    const pad = (n) => String(n).padStart(2, "0");
    const fmt = () => {
      const d = new Date();
      return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds()) + " UTC";
    };
    clock.textContent = fmt();
    setInterval(() => { clock.textContent = fmt(); }, 1000);
  }

  // Show the active JWKS kid in the topbar once it loads.
  const kidEl = document.getElementById("jwks-kid");
  if (kidEl) {
    fetch("/api/auth/jwks").then(r => r.json()).then(j => {
      const kid = j && j.keys && j.keys[0] && j.keys[0].kid;
      if (kid) kidEl.textContent = "kid " + String(kid).slice(0, 4);
    }).catch(() => {});
  }

  // Rotating empathy prompt on the signed-out card.
  const empathy = document.getElementById("empathy");
  if (empathy) {
    let prompts = [];
    try { prompts = JSON.parse(empathy.dataset.prompts || "[]"); } catch (_) {}
    const bodyEl = empathy.querySelector(".empathy-body");
    const numEl = empathy.querySelector(".empathy-num");
    const total = prompts.length;
    if (total && bodyEl) {
      let i = Math.floor(Math.random() * total);
      const render = () => {
        bodyEl.textContent = prompts[i];
        if (numEl) numEl.textContent = "Q · " + String(i + 1).padStart(2, "0") + " / " + String(total).padStart(2, "0");
        // re-trigger fade animation
        bodyEl.style.animation = "none";
        // force reflow
        void bodyEl.offsetWidth;
        bodyEl.style.animation = "";
      };
      render();
      setInterval(() => { i = (i + 1) % total; render(); }, 9000);
    }
  }

  // Off-world emigration ticker.
  const ticker = document.getElementById("offworld");
  if (ticker) {
    let pitches = [];
    try { pitches = JSON.parse(ticker.dataset.pitches || "[]"); } catch (_) {}
    const line = ticker.querySelector(".offworld-line");
    if (pitches.length && line) {
      let i = 0;
      line.textContent = pitches[i];
      setInterval(() => {
        i = (i + 1) % pitches.length;
        line.textContent = pitches[i];
      }, 6400);
    }
  }

  // Decoded / raw tabs + copy button on the Subject Profile section.
  const subj = document.getElementById("subject-profile");
  if (subj) {
    const decoded = subj.querySelector("[data-pane='decoded']");
    const rawPane = subj.querySelector("[data-pane='raw']");
    const tabs = subj.querySelectorAll(".claims-tab");
    tabs.forEach(t => t.addEventListener("click", () => {
      tabs.forEach(x => x.classList.remove("is-active"));
      t.classList.add("is-active");
      const which = t.dataset.tab;
      if (decoded) decoded.style.display = which === "decoded" ? "" : "none";
      if (rawPane) rawPane.style.display = which === "raw" ? "" : "none";
    }));
    const copyBtn = subj.querySelector(".claims-copy");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const text = copyBtn.dataset.claims || "";
        try {
          await navigator.clipboard.writeText(text);
          copyBtn.classList.add("is-copied");
          const orig = copyBtn.textContent;
          copyBtn.textContent = "copied";
          setTimeout(() => {
            copyBtn.classList.remove("is-copied");
            copyBtn.textContent = orig;
          }, 1400);
        } catch (_) {}
      });
    }
  }
})();
