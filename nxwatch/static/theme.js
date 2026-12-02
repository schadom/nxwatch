// Theme switch: "system" follows the operating system, "light" and "dark" override it.
// The choice is a per-browser convenience, stored in localStorage.
(function () {
  var KEY = 'nxwatch-theme';
  var root = document.documentElement;

  function stored() {
    try { return localStorage.getItem(KEY) || 'system'; } catch (e) { return 'system'; }
  }

  function apply(choice) {
    if (choice === 'light' || choice === 'dark') root.setAttribute('data-theme', choice);
    else root.removeAttribute('data-theme');
    document.querySelectorAll('[data-theme-choice]').forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-theme-choice') === choice ? 'true' : 'false');
    });
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-theme-choice]');
    if (!btn) return;
    var choice = btn.getAttribute('data-theme-choice');
    try {
      if (choice === 'system') localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, choice);
    } catch (err) { /* storage unavailable: the choice lasts for this page only */ }
    apply(choice);
  });

  apply(stored());
})();
