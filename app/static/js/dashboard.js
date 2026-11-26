document.addEventListener('DOMContentLoaded', () => {
  const charts = [];
  const initial = window.initialDashboard;
  if (initial && typeof Chart !== 'undefined') {
    Chart.defaults.color = '#91A4BF';
    Chart.defaults.borderColor = 'rgba(112, 145, 190, .12)';
    Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
    const options = {
      responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { grid: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0 } } }
    };
    charts.push(new Chart(document.getElementById('loginChart'), {
      type: 'line',
      data: { labels: initial.labels, datasets: [
        { label: 'Başarılı', data: initial.success_series, borderColor: '#00D98B', backgroundColor: 'rgba(0,217,139,.08)', fill: true, tension: .35 },
        { label: 'Başarısız', data: initial.failed_series, borderColor: '#FF4055', backgroundColor: 'rgba(255,64,85,.05)', fill: true, tension: .35 }
      ] },
      options
    }));
    charts.push(new Chart(document.getElementById('failureChart'), {
      type: 'bar',
      data: { labels: initial.labels, datasets: [
        { label: 'Başarısız', data: initial.failed_series, backgroundColor: 'rgba(255,64,85,.72)', borderRadius: 3 }
      ] },
      options
    }));
  }

  const setText = (id, value) => { document.getElementById(id).textContent = value; };
  const showStatus = (database, ingestion) => {
    setText('databaseStatus', database);
    setText('ingestionStatus', ingestion);
    document.getElementById('databaseStatus').classList.toggle('status-unavailable', database !== 'Çevrimiçi');
    document.getElementById('ingestionStatus').classList.toggle('status-unavailable', ingestion !== 'Olay alındı');
  };

  function renderRecent(events) {
    const body = document.getElementById('recentEvents');
    body.replaceChildren();
    if (!events.length) {
      const cell = body.insertRow().insertCell();
      cell.colSpan = 5;
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'Henüz giriş olayı bulunmuyor.';
      cell.append(empty);
      return;
    }
    for (const event of events) {
      const row = body.insertRow();
      for (const value of ['#' + event.id, event.timestamp, event.ip_address, event.username]) {
        row.insertCell().textContent = value;
      }
      const badge = document.createElement('span');
      badge.className = event.success ? 'badge success' : 'badge danger';
      badge.textContent = event.success ? 'Başarılı' : 'Başarısız';
      row.insertCell().append(badge);
    }
  }

  async function refresh() {
    try {
      const response = await fetch('/api/dashboard-stats', { cache: 'no-store' });
      if (response.status === 401 || response.status === 403) {
        showStatus('Durum bilinmiyor', 'Durum bilinmiyor');
        return;
      }
      if (!response.ok && response.status !== 503) throw new Error('Dashboard unavailable');
      const stats = await response.json();
      showStatus(stats.database_status, stats.ingestion_status);
      if (!response.ok) return;
      setText('metricTotal', stats.total);
      setText('metricSuccess', stats.successful);
      setText('metricFailed', stats.failed);
      setText('metricRate', stats.failure_rate + '%');
      setText('metricIps', stats.unique_ips);
      setText('metricApps', stats.connected_apps);
      renderRecent(stats.recent);
      if (charts.length) {
        const [logins, failures] = charts;
        logins.data.labels = failures.data.labels = stats.labels;
        logins.data.datasets[0].data = stats.success_series;
        logins.data.datasets[1].data = stats.failed_series;
        failures.data.datasets[0].data = stats.failed_series;
        charts.forEach(chart => chart.update('none'));
      }
    } catch (_) {
      showStatus('Durum bilinmiyor', 'Durum bilinmiyor');
    } finally {
      setTimeout(refresh, 5000);
    }
  }
  setTimeout(refresh, 5000);
});
