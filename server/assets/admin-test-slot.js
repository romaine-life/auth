(() => {
  const card = document.getElementById("test-slot-model-card");
  if (!card) return;
  const btn = document.getElementById("approve-test-slot-model");
  const result = document.getElementById("test-slot-model-result");
  const meta = document.getElementById("test-slot-model-meta");
  const err = document.getElementById("test-slot-model-error");
  if (!btn || !result || !meta || !err) return;

  btn.addEventListener("click", async () => {
    btn.disabled = true;
    err.style.display = "none";
    err.textContent = "";
    result.style.display = "none";
    try {
      const res = await fetch("/admin/test-slot-model-approvals/grants", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session_id: card.dataset.sessionId || "",
          session_scope: card.dataset.sessionScope || "",
          mode: card.dataset.mode || "",
          provider: card.dataset.provider || "",
          model: card.dataset.model || "",
          effort: card.dataset.effort || "",
          low_model: card.dataset.lowModel || "",
          low_effort: card.dataset.lowEffort || "",
          reason: card.dataset.reason || "",
          request_event_id: card.dataset.requestEventId || "",
          ttl_seconds: Number(card.dataset.ttlSeconds || "3600"),
        }),
      });
      const body = await res.json();
      if (!res.ok) {
        throw new Error(body.error || body.detail || ("HTTP " + res.status));
      }
      const grant = body.tank || body;
      const requested = (grant.model || card.dataset.model || "?") + " / " + (grant.effort || card.dataset.effort || "?");
      meta.textContent = "approved " + requested + " for session " + (grant.session_id || card.dataset.sessionId || "") + " until " + (grant.expires_at || "expiry unknown");
      result.style.display = "";
    } catch (e) {
      err.textContent = "approval failed: " + (e && e.message ? e.message : String(e));
      err.style.display = "";
    } finally {
      btn.disabled = false;
    }
  });
})();
