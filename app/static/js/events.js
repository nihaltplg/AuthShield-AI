document.addEventListener('DOMContentLoaded', () => {
  let page = 1;
  const body = document.getElementById('eventsBody');
  const search = document.getElementById('eventSearch');
  const filter = document.getElementById('eventFilter');
  async function loadEvents() {
    const params = new URLSearchParams({ page, per_page: 20, search: search.value, success: filter.value });
    try {
      const response = await fetch('/api/events?' + params);
      if (!response.ok) return;
      const data = await response.json();
      body.innerHTML = data.events.map(event => { const date = new Date(event.timestamp); const tr = date.toLocaleString('tr-TR', { timeZone: 'Europe/Istanbul', day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }); return `<tr><td>${tr}</td><td>${escapeHtml(event.application)}</td><td>${escapeHtml(event.username)}</td><td>${escapeHtml(event.ip_address)}</td><td><span class="badge ${event.success ? 'success' : 'danger'}">${event.success ? 'Başarılı' : 'Başarısız'}</span></td></tr>`; }).join('');
      document.getElementById('emptyEvents').style.display = data.events.length ? 'none' : 'block';
      document.getElementById('pageInfo').textContent = `Sayfa ${data.page} / ${Math.max(data.pages, 1)} (${data.total} olay)`;
      document.getElementById('prevPage').disabled = page <= 1;
      document.getElementById('nextPage').disabled = page >= data.pages;
    } catch (_) {}
  }
  function escapeHtml(value) { const div = document.createElement('div'); div.textContent = value ?? ''; return div.innerHTML; }
  search.addEventListener('input', () => { page = 1; loadEvents(); }); filter.addEventListener('change', () => { page = 1; loadEvents(); });
  document.getElementById('prevPage').addEventListener('click', () => { if (page > 1) { page--; loadEvents(); } });
  document.getElementById('nextPage').addEventListener('click', () => { page++; loadEvents(); });
  loadEvents(); setInterval(loadEvents, 5000);
});
