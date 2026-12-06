document.addEventListener('DOMContentLoaded', () => {
  let page = 1;
  let timer;
  let pending;
  const endpoint = document.getElementById('eventsPage').dataset.eventsUrl;
  const body = document.getElementById('eventsBody');
  const search = document.getElementById('eventSearch');
  const filter = document.getElementById('eventFilter');
  const error = document.getElementById('eventsError');
  const message = document.getElementById('eventsErrorMessage');
  const login = document.getElementById('eventsLogin');
  const empty = document.getElementById('emptyEvents');
  const previous = document.getElementById('prevPage');
  const next = document.getElementById('nextPage');

  function addCell(row, value) {
    const cell = row.insertCell();
    cell.textContent = value ?? '';
    return cell;
  }

  function render(data) {
    body.replaceChildren();
    for (const item of data.events) {
      const row = body.insertRow();
      const date = new Date(item.timestamp);
      addCell(row, Number.isNaN(date.getTime()) ? item.timestamp : date.toLocaleString('tr-TR', {
        timeZone: 'Europe/Istanbul', day: '2-digit', month: '2-digit', year: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit',
      }));
      addCell(row, item.application);
      addCell(row, item.username);
      addCell(row, item.ip_address);
      const result = addCell(row, '');
      const badge = document.createElement('span');
      badge.className = item.success ? 'badge success' : 'badge danger';
      badge.textContent = item.success ? 'Başarılı' : 'Başarısız';
      result.append(badge);
    }
    empty.textContent = search.value.trim() || filter.value
      ? 'Filtrelere uygun giriş olayı bulunamadı.' : 'Henüz giriş olayı bulunmuyor.';
    empty.hidden = data.events.length > 0;
    document.getElementById('pageInfo').textContent = `Sayfa ${data.page} / ${Math.max(data.pages, 1)} (${data.total} olay)`;
    previous.disabled = data.page <= 1;
    next.disabled = data.pages === 0 || data.page >= data.pages;
    error.hidden = true;
  }

  function showError(text, signedOut = false) {
    message.textContent = text;
    login.hidden = !signedOut;
    error.hidden = false;
    empty.hidden = true;
    if (signedOut) {
      body.replaceChildren();
      previous.disabled = true;
      next.disabled = true;
    }
  }

  async function loadEvents() {
    clearTimeout(timer);
    pending?.abort();
    const controller = new AbortController();
    pending = controller;
    let refresh = true;
    const params = new URLSearchParams({ page, per_page: 20, search: search.value, success: filter.value });
    try {
      const response = await fetch(endpoint + '?' + params, {
        cache: 'no-store',
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      if (response.status === 401 || response.redirected) {
        refresh = false;
        showError('Oturum sona erdi.', true);
        return;
      }
      if (response.status === 403) {
        refresh = false;
        showError('Olayları görüntülemek için şirket yöneticisi yetkisi gerekli.');
        body.replaceChildren();
        previous.disabled = true;
        next.disabled = true;
        return;
      }
      if (response.status === 503) {
        showError('Veritabanına geçici olarak erişilemiyor.');
        return;
      }
      if (!response.ok || !response.headers.get('content-type')?.includes('application/json')) {
        showError('Olay servisi geçerli bir yanıt vermedi.');
        return;
      }
      const data = await response.json();
      if (controller.signal.aborted) return;
      if (data.page > Math.max(data.pages, 1)) {
        page = Math.max(data.pages, 1);
        loadEvents();
        return;
      }
      render(data);
    } catch (failure) {
      if (failure.name !== 'AbortError') showError('Olay servisine ulaşılamadı. Yeniden denenecek.');
    } finally {
      if (pending === controller) {
        pending = null;
        if (refresh && !controller.signal.aborted) timer = setTimeout(loadEvents, 5000);
      }
    }
  }

  function filterChanged() {
    page = 1;
    pending?.abort();
    previous.disabled = true;
    next.disabled = true;
    clearTimeout(timer);
    timer = setTimeout(loadEvents, 200);
  }
  search.addEventListener('input', filterChanged);
  filter.addEventListener('change', filterChanged);
  previous.addEventListener('click', () => { if (page > 1) { page -= 1; loadEvents(); } });
  next.addEventListener('click', () => { page += 1; loadEvents(); });
  loadEvents();
});
