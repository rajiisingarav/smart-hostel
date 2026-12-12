(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  // Sidebar (app) and menu (public) toggles
  var side = $('#side'), scrim = $('#scrim'), sideBtn = $('.side-toggle');
  function setSide(open) { if (!side) return; side.classList.toggle('open', open); scrim.classList.toggle('show', open); }
  if (sideBtn) sideBtn.addEventListener('click', function () { setSide(!side.classList.contains('open')); });
  if (scrim) scrim.addEventListener('click', function () { setSide(false); });
  var pubBtn = $('.pub-toggle'), pubNav = $('#pubnav');
  if (pubBtn) pubBtn.addEventListener('click', function () {
    var open = pubNav.classList.toggle('open'); pubBtn.setAttribute('aria-expanded', open);
  });

  // Dismissible flash messages (success messages fade after a few seconds)
  $$('.flash').forEach(function (f) {
    var x = $('.x', f); if (x) x.addEventListener('click', function () { f.remove(); });
    if (f.classList.contains('f-success')) setTimeout(function () { f.remove(); }, 5000);
  });

  // Confirm before destructive actions
  $$('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); });
  });

  // Client-side validation with inline messages (server re-validates everything)
  function showError(el, msg) {
    el.classList.add('invalid');
    var holder = el.closest('.field') || el.parentNode, m = $('.err-msg', holder);
    if (!m) { m = document.createElement('span'); m.className = 'err-msg'; m.setAttribute('role', 'alert'); holder.appendChild(m); }
    m.textContent = msg;
  }
  function clearError(el) {
    el.classList.remove('invalid');
    var holder = el.closest('.field') || el.parentNode, m = $('.err-msg', holder);
    if (m) m.remove();
  }
  function validateField(el) {
    clearError(el);
    if (el.disabled || el.type === 'hidden') return true;
    if (!el.checkValidity()) {
      var label = ($('.lbl', el.closest('.field') || document) || {}).textContent || 'This field';
      label = label.replace('optional', '').trim();
      var v = el.validity, msg = el.title || 'Please check this field.';
      if (v.valueMissing) msg = label + ' is required.';
      else if (v.typeMismatch) msg = 'Enter a valid ' + (el.type === 'email' ? 'email address' : 'value') + '.';
      else if (v.tooShort) msg = label + ' must be at least ' + el.minLength + ' characters.';
      else if (v.rangeUnderflow || v.rangeOverflow) msg = label + ' must be between ' + el.min + ' and ' + el.max + '.';
      showError(el, msg); return false;
    }
    return true;
  }
  $$('form[data-validate]').forEach(function (form) {
    var fields = $$('input,select,textarea', form);
    fields.forEach(function (el) {
      el.addEventListener('blur', function () { if (el.value !== '') validateField(el); });
      el.addEventListener('input', function () { if (el.classList.contains('invalid')) validateField(el); });
    });
    form.addEventListener('submit', function (e) {
      var ok = true, first = null;
      fields.forEach(function (el) { if (!validateField(el)) { ok = false; first = first || el; } });
      var pw = form.elements['password'], cpw = form.elements['confirm_password'];
      if (ok && pw && cpw && pw.value !== cpw.value) { showError(cpw, 'Passwords do not match.'); ok = false; first = cpw; }
      var np = form.elements['new_password'], cur = form.elements['current_password'];
      if (ok && np && cur && np.value && !cur.value) { showError(cur, 'Enter your current password to set a new one.'); ok = false; first = cur; }
      if (!ok) { e.preventDefault(); if (first) first.focus(); }
    });
  });
})();
