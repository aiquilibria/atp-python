// Light or dark, before anything is drawn: "light" or "dark" on the
// document's element, as the console's layout does (frontend/app/layout.tsx).
// The console follows the user's choice kept in the browser, else the
// system; the app has no such choice to read and follows the system, also
// when it changes while the app is open. Dark when it cannot tell, as there.
(function () {
  'use strict';
  var root = document.documentElement;
  function set(dark) {
    root.classList.remove('light', 'dark');
    root.classList.add(dark ? 'dark' : 'light');
  }
  try {
    var query = window.matchMedia('(prefers-color-scheme: dark)');
    set(query.matches);
    var changed = function (e) { set(e.matches); };
    if (query.addEventListener) query.addEventListener('change', changed);
    else if (query.addListener) query.addListener(changed);
  } catch (e) {
    set(true);
  }
})();
