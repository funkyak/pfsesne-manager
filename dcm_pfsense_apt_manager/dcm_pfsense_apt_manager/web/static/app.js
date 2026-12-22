// DCM Pfsense APT Manager: times in the browser's own time zone, confirmations, expand-all.
(function () {
  function pad(n) { return (n < 10 ? '0' : '') + n }
  document.querySelectorAll('[data-utc]').forEach(function (el) {
    var v = el.getAttribute('data-utc')
    if (!v) return
    var d = new Date(v.replace(' ', 'T') + 'Z')
    if (isNaN(d)) return
    var t = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds())
    el.textContent = el.hasAttribute('data-time-only') ? t
      : d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + t
    el.title = v + ' UTC'
  })
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault()
    })
  })
  var r = document.querySelector('[data-refresh]')
  if (r) r.addEventListener('click', function () { window.location.reload() })
})()
