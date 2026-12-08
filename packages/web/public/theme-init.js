(function () {
  try {
    var saved = localStorage.getItem('keyveil_theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (e) {}
})();
