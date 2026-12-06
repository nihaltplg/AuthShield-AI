document.addEventListener("DOMContentLoaded", () => {
  const token = document.querySelector('meta[name="csrf-token"]')?.content;
  const trackingFeedback = document.getElementById("ipFeedback");
  const blockFeedback = document.getElementById("blockFeedback");

  async function send(url, method, body) {
    const response = await fetch(url, {
      method,
      headers: { "Content-Type": "application/json", "X-CSRFToken": token },
      body: body ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
    });
    if (!response.ok || response.redirected) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.error || "İşlem tamamlanamadı. Oturumu ve bağlantıyı kontrol edin.");
    }
  }

  function onForm(form, method, feedback, toRequest, reload = true) {
    form?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = event.submitter;
      if (button?.disabled) return;
      if (button) button.disabled = true;
      feedback.textContent = "";
      try {
        const [url, data] = toRequest(new FormData(form));
        await send(url, method, data);
        if (reload) window.location.reload();
        else feedback.textContent = "Ayar kaydedildi.";
      } catch (error) {
        feedback.textContent = error.message;
      } finally {
        if (button) button.disabled = false;
      }
    });
  }

  const tracking = document.getElementById("ipForm");
  onForm(tracking, "POST", trackingFeedback, values => [tracking.dataset.url, Object.fromEntries(values)]);
  const manual = document.getElementById("manualBlock");
  onForm(manual, "POST", blockFeedback, values => [values.get("application"), {
    ip_address: values.get("ip_address"), reason: values.get("reason"),
    duration_seconds: Number(values.get("duration_seconds")),
  }]);
  document.querySelectorAll(".block-policy").forEach(form => {
    onForm(form, "PUT", form.querySelector(".policy-feedback"), values => [form.dataset.url, {
      enabled: values.get("enabled") === "true", duration_seconds: Number(values.get("duration_seconds")),
    }], false);
  });

  for (const button of document.querySelectorAll(".ip-toggle, .block-revoke")) {
    button.addEventListener("click", async () => {
      const tracking = button.classList.contains("ip-toggle");
      button.disabled = true;
      try {
        await send(button.dataset.url, tracking ? "PATCH" : "DELETE",
          tracking ? { is_active: button.dataset.active !== "true" } : undefined);
        window.location.reload();
      } catch (error) {
        (tracking ? trackingFeedback : blockFeedback).textContent = error.message;
        button.disabled = false;
      }
    });
  }

  const timers = document.querySelectorAll("[data-block-expiry]");
  function updateRemaining() {
    for (const item of timers) {
      const seconds = Math.max(0, Math.ceil((Date.parse(item.dataset.blockExpiry) - Date.now()) / 1000));
      item.textContent = seconds ? `${Math.floor(seconds / 60)} dk ${seconds % 60} sn` : "Süre doldu";
      if (!seconds) {
        item.previousElementSibling.hidden = true;
        item.closest("tr").querySelector(".block-revoke").hidden = true;
      }
    }
  }
  if (timers.length) {
    updateRemaining();
    setInterval(updateRemaining, 1000);
  }
});
