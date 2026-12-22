document.addEventListener('DOMContentLoaded', () => {
  const unresolved = document.getElementById('unresolvedAlertCount');
  const badge = document.querySelector('.sidebar-alert-wrap');
  const formatCount = value => {
    unresolved.textContent = value > 99 ? '99+' : String(value);
    unresolved.hidden = value === 0;
  };
  async function refreshUnresolved() {
    try {
      const response = await fetch(badge.dataset.summaryUrl, { cache: 'no-store', headers: { Accept: 'application/json' } });
      if (!response.ok) return;
      const data = await response.json();
      if (Number.isInteger(data.unresolved) && data.unresolved >= 0) formatCount(data.unresolved);
    } catch (_) { /* Keep the last server-rendered count while temporarily offline. */ }
  }
  const unresolvedTimer = setInterval(refreshUnresolved, 12000);
  document.querySelectorAll('.alert-detail-trigger').forEach(trigger => {
    trigger.addEventListener('click', () => {
      const panel = document.getElementById(trigger.getAttribute('aria-controls'));
      const opening = panel.hidden;
      document.querySelectorAll('.alert-detail-body').forEach(item => { item.hidden = true; });
      document.querySelectorAll('.alert-detail-trigger').forEach(item => item.setAttribute('aria-expanded', 'false'));
      panel.hidden = !opening;
      trigger.setAttribute('aria-expanded', String(opening));
    });
  });
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;
  const statusLabels = { open: 'Açık', investigating: 'İnceleniyor', resolved: 'Çözüldü' };
  const statusClasses = { open: 'danger', investigating: 'badge-warning', resolved: 'success' };

  document.querySelectorAll('.alert-status-save').forEach(button => {
    button.addEventListener('click', async () => {
      const cell = button.closest('.alert-status-cell');
      const select = cell.querySelector('.alert-status-select');
      const feedback = cell.querySelector('.alert-feedback');
      const badge = cell.querySelector('[data-status-badge]');
      const previousStatus = select.dataset.currentStatus;
      button.disabled = true;
      feedback.textContent = '';

      try {
        const response = await fetch(button.dataset.url, {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrfToken
          },
          body: JSON.stringify({ status: select.value })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || 'Durum kaydedilemedi.');

        select.dataset.currentStatus = result.status;
        badge.textContent = statusLabels[result.status];
        badge.className = `badge ${statusClasses[result.status]}`;
        for (const [key, value] of Object.entries(result.summary)) {
          document.getElementById('alert-' + key).textContent = value;
        }
        if (Number.isInteger(result.summary.unresolved)) formatCount(result.summary.unresolved);
        const statusFilter = document.getElementById('alertFilters').dataset.statusFilter;
        if (statusFilter && statusFilter !== result.status) {
          const url = new URL(window.location.href);
          url.searchParams.delete('page');
          window.location.assign(url);
        }
        feedback.textContent = 'Durum güncellendi.';
      } catch (error) {
        select.value = previousStatus;
        feedback.textContent = error.message || 'İstek tamamlanamadı.';
      } finally {
        button.disabled = false;
      }
    });
  });
  window.addEventListener('pagehide', () => clearInterval(unresolvedTimer), { once: true });
});
