// Scan jobs page: periodic refresh while scans run, and the live view of a scan's lookups.
(function () {
  var MAX_LINES = 2000;
  var page = document.getElementById('jobs-page');
  var dialog = document.getElementById('live');
  if (!dialog) return;
  var log = document.getElementById('live-log');
  var nameEl = document.getElementById('live-name');
  var statsEl = document.getElementById('live-stats');
  var countEl = document.getElementById('live-count');
  var filter = document.getElementById('live-filter');
  var follow = document.getElementById('live-follow');
  var pauseBtn = document.getElementById('live-pause');
  var source = null;
  var paused = false;
  var held = [];
  var shown = 0;

  // Refresh the page every 5 seconds while scans run, but never while the live view is open.
  if (page && page.getAttribute('data-live-reload') === '1') {
    setInterval(function () { if (!dialog.open) location.reload(); }, 5000);
  }

  function kind(e) {
    if (e.p === 'confirm') return 'confirm';
    if (e.st === 'NXDOMAIN') return 'free';
    if (e.st === 'NOERROR') return 'taken';
    return e.st === 'SERVFAIL' ? 'fail broken' : 'fail noanswer';
  }

  function pad(text, width) {
    text = String(text);
    return text.length >= width ? text + ' ' : text + new Array(width - text.length + 1).join(' ');
  }

  function line(e) {
    var div = document.createElement('div');
    div.className = 'line ' + kind(e);
    var ms = e.ms + ' ms';
    div.textContent = pad(e.t, 14) + pad(e.p, 9) + pad(e.d, 26) + pad(e.r, 18) + pad(e.st, 10) + ms +
      (e.x ? '   ' + e.x : '');
    return div;
  }

  function append(events) {
    if (!events.length) return;
    var frag = document.createDocumentFragment();
    events.forEach(function (e) { frag.appendChild(line(e)); });
    log.appendChild(frag);
    shown += events.length;
    while (log.childNodes.length > MAX_LINES) log.removeChild(log.firstChild);
    if (follow.checked) log.scrollTop = log.scrollHeight;
  }

  function updateCount() {
    countEl.textContent = paused
      ? 'Paused · ' + held.length.toLocaleString() + ' new lookups waiting'
      : shown.toLocaleString() + ' lookups received';
  }

  function stats(s) {
    var parts = [s.checked.toLocaleString() + ' of ' + s.total.toLocaleString() + ' checked',
      s.phase, Math.round(s.rate) + ' lookups/s', 'running ' + s.elapsed];
    if (s.remaining) parts.push(s.remaining + ' left');
    if (s.broken) parts.push(s.broken.toLocaleString() + ' broken DNS');
    if (s.no_answer) parts.push(s.no_answer.toLocaleString() + ' no answer');
    statsEl.textContent = parts.join(' · ');
  }

  function note(text) {
    var div = document.createElement('div');
    div.className = 'line note-line';
    div.textContent = text;
    log.appendChild(div);
    if (follow.checked) log.scrollTop = log.scrollHeight;
  }

  function open(runId, name) {
    close();
    nameEl.textContent = name;
    statsEl.textContent = 'Connecting…';
    log.textContent = '';
    held = [];
    shown = 0;
    setPaused(false);
    dialog.showModal();
    source = new EventSource('/jobs/' + encodeURIComponent(runId) + '/live');
    source.onmessage = function (msg) {
      var data = JSON.parse(msg.data);
      stats(data.stats);
      if (paused) {
        held = held.concat(data.events).slice(-MAX_LINES);
      } else {
        append(data.events);
      }
      updateCount();
    };
    source.addEventListener('end', function () {
      append(held);
      held = [];
      note('— Scan finished. Close this window to see the result. —');
      statsEl.textContent = 'Finished';
      source.close();
      source = null;
    });
    source.onerror = function () {
      if (source && source.readyState === EventSource.CLOSED) statsEl.textContent = 'Connection lost.';
      else statsEl.textContent = 'Reconnecting…';
    };
  }

  function close() {
    if (source) { source.close(); source = null; }
  }

  function setPaused(value) {
    paused = value;
    pauseBtn.textContent = paused ? 'Resume' : 'Pause';
    pauseBtn.setAttribute('aria-pressed', paused ? 'true' : 'false');
    if (!paused && held.length) { append(held); held = []; }
    updateCount();
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-live]');
    if (btn) open(btn.getAttribute('data-live'), btn.getAttribute('data-name'));
  });
  document.getElementById('live-close').addEventListener('click', function () { dialog.close(); });
  dialog.addEventListener('close', function () {
    close();
    if (page && page.getAttribute('data-live-reload') === '1') location.reload();
  });
  // Clicking the backdrop closes the dialog.
  dialog.addEventListener('click', function (e) { if (e.target === dialog) dialog.close(); });
  pauseBtn.addEventListener('click', function () { setPaused(!paused); });
  document.getElementById('live-clear').addEventListener('click', function () {
    log.textContent = '';
    held = [];
    updateCount();
  });
  filter.addEventListener('change', function () {
    log.setAttribute('data-filter', filter.value);
    if (follow.checked) log.scrollTop = log.scrollHeight;
  });
})();
