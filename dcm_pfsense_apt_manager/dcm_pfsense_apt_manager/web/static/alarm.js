// A tone when a firewall needs a person, so the team hears it. Browsers only play sound after a click on the page;
// the red banner shows either way. While the alarm stands the page looks again every 30 s, but never while someone
// is filling in a form.
(function () {
  var edited = false
  document.addEventListener('input', function () { edited = true })
  function reload () {
    var a = document.activeElement
    if (!edited && !(a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName))) window.location.href = window.location.href.split('#')[0]
  }
  var al = document.querySelector('[data-alarm]')
  if (!al) { setInterval(reload, 60000); return }
  if (al.getAttribute('data-sound') !== 'on') { setInterval(reload, 30000); return }
  function beep () {
    try {
      var ctx = new (window.AudioContext || window.webkitAudioContext)()
      ;[0, 0.35].forEach(function (t) {
        var o = ctx.createOscillator(); var g = ctx.createGain()
        o.frequency.value = 880; o.connect(g); g.connect(ctx.destination)
        g.gain.setValueAtTime(0.2, ctx.currentTime + t); g.gain.setValueAtTime(0, ctx.currentTime + t + 0.2)
        o.start(ctx.currentTime + t); o.stop(ctx.currentTime + t + 0.25)
      })
    } catch (e) {}
  }
  beep()
  document.addEventListener('click', beep, { once: true })
  setInterval(reload, 30000)
})()
