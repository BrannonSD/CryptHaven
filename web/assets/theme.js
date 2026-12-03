// Applies the saved colour theme before first paint (loaded synchronously in <head>).
(function () {
  try {
    var theme = localStorage.getItem('ch.theme');
    if (theme === 'light' || theme === 'dark') document.documentElement.setAttribute('data-theme', theme);
  } catch (e) { /* storage unavailable: follow the system theme */ }
})();
