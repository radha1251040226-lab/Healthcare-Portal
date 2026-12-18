(function () {
  const body = document.body;
  const collapseBtn = document.getElementById('sidebarCollapseBtn');
  const mobileBtn = document.getElementById('mobileMenuBtn');
  const backdrop = document.getElementById('sidebarBackdrop');

  // Restore user preferences
  if (window.innerWidth > 960 && localStorage.getItem('hc_sidebar_collapsed') === '1') {
    body.classList.add('sidebar-collapsed');
  }
  if (localStorage.getItem('hc_density') === 'compact') {
    body.classList.add('density-compact');
  }

  if (collapseBtn) {
    collapseBtn.addEventListener('click', function () {
      const collapsed = body.classList.toggle('sidebar-collapsed');
      localStorage.setItem('hc_sidebar_collapsed', collapsed ? '1' : '0');
    });
  }

  function closeMobileNav() {
    body.classList.remove('mobile-nav-open');
  }

  if (mobileBtn) {
    mobileBtn.addEventListener('click', function () {
      body.classList.toggle('mobile-nav-open');
    });
  }

  if (backdrop) {
    backdrop.addEventListener('click', closeMobileNav);
  }

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeMobileNav();
  });

  // Prevent browser-history (bfcache) viewing of protected pages after logout
  window.addEventListener('pageshow', function (event) {
    if (event.persisted) {
      window.location.reload();
    }
  });

  // Smart top-left back arrow preserving role & parent fallback
  window.goBackWithFallback = function (fallbackUrl) {
    const targetFallback = fallbackUrl || '/';
    try {
      if (document.referrer) {
        const ref = new URL(document.referrer);
        const cur = new URL(window.location.href);
        const blocked = ['/login', '/logout', '/approve', '/deny', '/update-record'];
        const isBlocked = blocked.some(function (p) { return ref.pathname.indexOf(p) === 0; });
        if (ref.origin === cur.origin && ref.pathname !== cur.pathname && !isBlocked && window.history.length > 1) {
          window.history.back();
          return;
        }
      }
    } catch (e) {}
    window.location.href = targetFallback;
  };

  // Automatic CSRF hidden token injection + subtle loading indicator on form submit
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfValue = csrfMeta ? csrfMeta.getAttribute('content') : '';
  document.querySelectorAll('form').forEach(function (form) {
    if (csrfValue && (form.method || '').toUpperCase() === 'POST' && !form.querySelector('input[name="csrf_token"]')) {
      const hidden = document.createElement('input');
      hidden.type = 'hidden';
      hidden.name = 'csrf_token';
      hidden.value = csrfValue;
      form.appendChild(hidden);
    }
    form.addEventListener('submit', function () {
      const btn = form.querySelector('button[type="submit"]');
      if (btn && !btn.dataset.loadingBound) {
        btn.dataset.loadingBound = '1';
        btn.style.opacity = '0.82';
      }
    });
  });

  // Global Toast
  window.showToast = function (text) {
    let toast = document.getElementById('globalToast');
    if (!toast) {
      toast = document.createElement('div');
      toast.id = 'globalToast';
      toast.className = 'toast-msg';
      document.body.appendChild(toast);
    }
    toast.textContent = text;
    toast.classList.add('show');
    clearTimeout(toast._timer);
    toast._timer = setTimeout(function () {
      toast.classList.remove('show');
    }, 2200);
  };

  window.copyText = function (text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        window.showToast((label || 'Copied') + ': ' + text);
      });
    } else {
      window.showToast(text);
    }
  };

  // Interactive Data Table (search, filter, sort, pagination)
  window.initDataTable = function (opts) {
    const table = document.getElementById(opts.tableId);
    if (!table) return;
    const tbody = table.querySelector('tbody');
    const allRows = Array.from(tbody.querySelectorAll('tr[data-row]'));
    const searchEl = opts.searchId ? document.getElementById(opts.searchId) : null;
    const filterEl = opts.filterId ? document.getElementById(opts.filterId) : null;
    const pageSizeEl = opts.pageSizeId ? document.getElementById(opts.pageSizeId) : null;
    const infoEl = opts.infoId ? document.getElementById(opts.infoId) : null;
    const prevBtn = opts.prevId ? document.getElementById(opts.prevId) : null;
    const nextBtn = opts.nextId ? document.getElementById(opts.nextId) : null;
    const emptyEl = opts.emptyId ? document.getElementById(opts.emptyId) : null;

    let page = 1;
    let pageSize = parseInt((pageSizeEl && pageSizeEl.value) || localStorage.getItem('hc_page_size') || '8', 10);
    if (pageSizeEl) pageSizeEl.value = String(pageSize);

    let sortCol = null;
    let sortAsc = true;

    function getFilteredRows() {
      const q = searchEl ? searchEl.value.trim().toLowerCase() : '';
      const f = filterEl ? filterEl.value.trim().toLowerCase() : '';
      return allRows.filter(function (row) {
        const hay = (row.dataset.search || row.textContent || '').toLowerCase();
        const cat = (row.dataset.filter || '').toLowerCase();
        const matchQ = !q || hay.indexOf(q) !== -1;
        const matchF = !f || cat === f;
        return matchQ && matchF;
      });
    }

    function render() {
      let rows = getFilteredRows();

      if (sortCol !== null) {
        rows.sort(function (a, b) {
          const av = (a.children[sortCol] ? a.children[sortCol].textContent : '').trim().toLowerCase();
          const bv = (b.children[sortCol] ? b.children[sortCol].textContent : '').trim().toLowerCase();
          if (av < bv) return sortAsc ? -1 : 1;
          if (av > bv) return sortAsc ? 1 : -1;
          return 0;
        });
        rows.forEach(function (r) { tbody.appendChild(r); });
      }

      const total = rows.length;
      const totalPages = Math.max(1, Math.ceil(total / pageSize));
      if (page > totalPages) page = totalPages;

      const start = (page - 1) * pageSize;
      const end = start + pageSize;

      allRows.forEach(function (r) { r.style.display = 'none'; });
      rows.slice(start, end).forEach(function (r) { r.style.display = ''; });

      if (emptyEl) {
        emptyEl.style.display = total === 0 ? '' : 'none';
      }

      if (infoEl) {
        if (total === 0) {
          infoEl.textContent = '0 matching entries';
        } else {
          infoEl.textContent = 'Showing ' + (start + 1) + '–' + Math.min(end, total) + ' of ' + total + ' (Page ' + page + ' / ' + totalPages + ')';
        }
      }
      if (prevBtn) prevBtn.disabled = page <= 1;
      if (nextBtn) nextBtn.disabled = page >= totalPages;
    }

    if (searchEl) searchEl.addEventListener('input', function () { page = 1; render(); });
    if (filterEl) filterEl.addEventListener('change', function () { page = 1; render(); });
    if (pageSizeEl) pageSizeEl.addEventListener('change', function () {
      pageSize = parseInt(this.value, 10) || 8;
      localStorage.setItem('hc_page_size', String(pageSize));
      page = 1;
      render();
    });
    if (prevBtn) prevBtn.addEventListener('click', function () { if (page > 1) { page--; render(); } });
    if (nextBtn) nextBtn.addEventListener('click', function () { page++; render(); });

    table.querySelectorAll('th.sortable').forEach(function (th, idx) {
      th.addEventListener('click', function () {
        const colIdx = Array.from(th.parentNode.children).indexOf(th);
        if (sortCol === colIdx) {
          sortAsc = !sortAsc;
        } else {
          sortCol = colIdx;
          sortAsc = true;
        }
        render();
      });
    });

    render();
  };

  // Pure SVG Bar Chart
  window.renderBarChart = function (containerId, items, palette) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!items || items.length === 0) {
      el.innerHTML = '<div style="text-align:center;color:#64748b;padding:36px 12px;font-size:13px;">No data recorded yet — chart populates automatically as records are added.</div>';
      return;
    }
    const colors = palette || ['#0d9488', '#2563eb', '#4f46e5', '#d97706', '#059669', '#0ea5e9'];
    const maxVal = Math.max.apply(null, items.map(function (i) { return i.value; }).concat([1]));
    const w = 440;
    const h = 190;
    const padL = 28, padR = 16, padT = 18, padB = 34;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const barGap = 14;
    const barW = Math.max(20, Math.min(54, (plotW - barGap * (items.length - 1)) / items.length));
    const totalBarsW = items.length * barW + (items.length - 1) * barGap;
    const startX = padL + Math.max(0, (plotW - totalBarsW) / 2);

    let svg = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;height:auto;overflow:visible;">';
    for (let g = 0; g <= 3; g++) {
      const gy = padT + (plotH * g) / 3;
      const gv = Math.round(maxVal * (1 - g / 3));
      svg += '<line x1="' + padL + '" y1="' + gy + '" x2="' + (w - padR) + '" y2="' + gy + '" stroke="#e2e8f0" stroke-dasharray="3 3"/>';
      svg += '<text x="' + (padL - 6) + '" y="' + (gy + 4) + '" text-anchor="end" font-size="10" fill="#94a3b8">' + gv + '</text>';
    }

    items.forEach(function (item, idx) {
      const x = startX + idx * (barW + barGap);
      const bh = Math.max(4, (item.value / maxVal) * plotH);
      const y = padT + plotH - bh;
      const color = colors[idx % colors.length];
      const shortLabel = item.label.length > 10 ? item.label.slice(0, 9) + '…' : item.label;
      svg += '<rect x="' + x + '" y="' + y + '" width="' + barW + '" height="' + bh + '" rx="6" fill="' + color + '"><title>' + item.label + ': ' + item.value + '</title></rect>';
      svg += '<text x="' + (x + barW / 2) + '" y="' + (y - 5) + '" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">' + item.value + '</text>';
      svg += '<text x="' + (x + barW / 2) + '" y="' + (h - 10) + '" text-anchor="middle" font-size="10.5" font-weight="600" fill="#475569">' + shortLabel + '</text>';
    });

    svg += '</svg>';
    el.innerHTML = svg;
  };

  // Pure SVG Donut Chart
  window.renderDonutChart = function (containerId, items, palette) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const total = (items || []).reduce(function (s, i) { return s + i.value; }, 0);
    if (!items || total === 0) {
      el.innerHTML = '<div style="text-align:center;color:#64748b;padding:36px 12px;font-size:13px;">No activity yet — breakdown appears once items exist.</div>';
      return;
    }
    const colors = palette || ['#0d9488', '#2563eb', '#d97706', '#dc2626', '#4f46e5'];
    const r = 56;
    const circ = 2 * Math.PI * r;
    let offset = 0;
    let circles = '';
    let legend = '<div class="chart-legend" style="justify-content:center;">';

    items.forEach(function (item, idx) {
      if (item.value <= 0) return;
      const pct = item.value / total;
      const len = pct * circ;
      const color = item.color || colors[idx % colors.length];
      circles += '<circle cx="80" cy="80" r="' + r + '" fill="none" stroke="' + color + '" stroke-width="18" stroke-dasharray="' + len + ' ' + circ + '" stroke-dashoffset="' + (-offset) + '"><title>' + item.label + ': ' + item.value + '</title></circle>';
      offset += len;
      legend += '<span class="legend-item"><span class="legend-dot" style="background:' + color + ';"></span>' + item.label + ' (<b>' + item.value + '</b>)</span>';
    });
    legend += '</div>';

    const svg = '<div style="display:flex;flex-direction:column;align-items:center;">' +
      '<svg width="160" height="160" viewBox="0 0 160 160" style="transform:rotate(-90deg);">' +
      '<circle cx="80" cy="80" r="' + r + '" fill="none" stroke="#f1f5f9" stroke-width="18"/>' +
      circles +
      '</svg>' +
      '<div style="margin-top:-98px;margin-bottom:58px;text-align:center;">' +
      '<div style="font-size:22px;font-weight:800;color:#0f172a;line-height:1;">' + total + '</div>' +
      '<div style="font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;margin-top:2px;">Total</div>' +
      '</div>' +
      legend +
      '</div>';
    el.innerHTML = svg;
  };
})();
