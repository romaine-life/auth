(() => {
  const btn = document.getElementById("mint-bot-token");
  if (!btn) return;
  const result = document.getElementById("bot-token-result");
  const meta = document.getElementById("bot-token-meta");
  const jwt = document.getElementById("bot-token-jwt");
  const copy = document.getElementById("bot-token-copy");
  const clear = document.getElementById("bot-token-clear");
  const err = document.getElementById("bot-token-error");

  const fmtExp = (exp) => {
    const d = new Date(exp * 1000);
    const iso = d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
    const hours = Math.round((exp - Date.now() / 1000) / 360) / 10;
    return iso + " · " + hours + "h from now";
  };

  btn.addEventListener("click", async () => {
    btn.disabled = true;
    err.style.display = "none";
    err.textContent = "";
    try {
      const res = await fetch("/admin/bot-tokens", { method: "POST", credentials: "same-origin" });
      const body = await res.json();
      if (!res.ok) {
        throw new Error(body.error || ("HTTP " + res.status));
      }
      meta.textContent = "expires " + fmtExp(body.expires_at) + " · role=admin · purpose=bot";
      jwt.value = body.token;
      result.style.display = "";
    } catch (e) {
      err.textContent = "mint failed: " + (e && e.message ? e.message : String(e));
      err.style.display = "";
    } finally {
      btn.disabled = false;
    }
  });

  copy && copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(jwt.value);
      const orig = copy.textContent;
      copy.textContent = "copied";
      setTimeout(() => { copy.textContent = orig; }, 1400);
    } catch (_) {
      // Fallback: select the textarea so the user can manually copy.
      jwt.select();
    }
  });

  clear && clear.addEventListener("click", () => {
    jwt.value = "";
    meta.textContent = "";
    result.style.display = "none";
  });
})();
