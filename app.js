async function handleFormSubmit(event) {
  const form = event.target;
  if (!form.matches("form[data-endpoint]")) return;
  event.preventDefault();
  const banner = document.getElementById("status-banner");
  const fd = new FormData(form);
  const payload = Object.fromEntries(fd.entries());
  if ("invite_code" in payload && !payload.invite_code.trim()) {
    delete payload.invite_code;
  }
  const res = await fetch(form.dataset.endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({ detail: "Unexpected error" }));
  if (!res.ok) {
    banner.textContent = data.detail || "Request failed.";
    banner.className = "error";
    return;
  }
  banner.textContent = data.message || "Success.";
  banner.className = "ok";
  if (data.redirect) {
    window.location.href = data.redirect;
  }
}

document.addEventListener("submit", handleFormSubmit);

document.addEventListener("DOMContentLoaded", async () => {
  const founderForm = document.getElementById("founder-auth-form");
  if (founderForm) {
    founderForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const banner = document.getElementById("status-banner");
      const payload = Object.fromEntries(new FormData(founderForm).entries());
      const res = await fetch("/api/founder/auth", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({ detail: "Authentication failed." }));
      if (!res.ok) {
        banner.textContent = data.detail || "Authentication failed.";
        banner.className = "error";
        return;
      }
      document.getElementById("founder-login-section").hidden = true;
      document.getElementById("founder-console").hidden = false;
      const ov = await fetch("/api/founder/overview");
      if (ov.ok) {
        document.getElementById("founder-data").textContent = JSON.stringify(await ov.json(), null, 2);
      }
    });
  }

  const wsRoot = document.getElementById("workspace-platforms");
  if (wsRoot) {
    const res = await fetch("/api/workspace");
    if (!res.ok) {
      wsRoot.textContent = "Please sign in to access your workspace.";
      return;
    }
    const data = await res.json();
    const visible = (data.platforms || []).filter((p) => p !== "ezqir");
    wsRoot.innerHTML = visible.map((p) => `<button type="button" data-platform="${p}">${p.toUpperCase()}</button>`).join(" ");
  }
});
