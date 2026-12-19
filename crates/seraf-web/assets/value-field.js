/* seraf admin UI: the value field of the add and edit variable form (ADR 0026).
 *
 * First-party script, served at /static/value-field.js and loaded with `defer` on signed-in
 * pages only. No dependencies, no inline script, no eval. It works on the markup of
 * templates/value_field.html; the contract (ids, data-* attributes, which elements exist in
 * which state) is written at the top of that template. Every text it shows comes from data-*
 * attributes of #value-field, set with textContent: it never builds markup from strings, never
 * writes a value outside its own control, never stores a value and never logs one.
 *
 * What it does
 *   - shows the group of the chosen format and disables the others (a disabled control is not
 *     sent), and keeps one control with id "v" and one error slot with id "v-error", because
 *     the error summary links to #v;
 *   - Secured: a new Multiline or File variable ticks it unless the admin touched the box;
 *   - a secured Multiline box hides when focus leaves it (Show, Hide, Replace), with a counter;
 *   - counter and live warnings (the scan of seraf-core's scan_pem, rule for rule);
 *   - "Load from file" into the box, and choosing a File (base64 into a hidden field);
 *   - the size checks that the server repeats, and the pasted line break of a Text value;
 *   - after a refusal, here or by the server, Save is stopped until the admin gives a value or changes the
 *     format: for a stored variable an empty value means "keep it", so the save would succeed
 *     with the old value.
 *
 * It starts on page load and again on `htmx:load`, because the form is swapped in when it is
 * shown again after an error. A form is set up once (the new form is a new element, so its
 * listeners are new too).
 */
(function () {
  'use strict';

  var FORMATS = ['text', 'multiline', 'file'];
  var KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
  // The Unicode White_Space characters, as Rust's str::trim sees them (not U+FEFF).
  var WS = '\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
  var WS_START = new RegExp('^[' + WS + ']+');
  var WS_END = new RegExp('[' + WS + ']+$');
  var B64_CHUNK = 0x3000; // a multiple of 3, so that the chunks join without padding

  /** The form that is on the page now (the document-level listeners ask it). */
  var live = null;

  // ---- plain helpers ---------------------------------------------------------------------

  function trimWs(s) {
    return s.replace(WS_START, '').replace(WS_END, '');
  }

  function trimEndWs(s) {
    return s.replace(WS_END, '');
  }

  /** Replaces each {placeholder} by its value; split and join, so that `$` means nothing. */
  function fill(template, values) {
    var out = template;
    Object.keys(values).forEach(function (k) {
      out = out.split('{' + k + '}').join(String(values[k]));
    });
    return out;
  }

  /** KiB with one decimal, rounded up, as the server writes it ("2.7"). */
  function kibNumber(bytes) {
    var tenths = Math.ceil((bytes * 10) / 1024);
    return Math.floor(tenths / 10) + '.' + (tenths % 10);
  }

  /** The file name for a shell: plain, or in single quotes; `./` in front of a leading dash. */
  function shellWord(s) {
    var word = /^[A-Za-z0-9._-]+$/.test(s) ? s : "'" + s.split("'").join("'\\''") + "'";
    return s.charAt(0) === '-' ? './' + word : word;
  }

  /** The length of a text in UTF-8 bytes, without making a copy of it. */
  function utf8Length(s) {
    var n = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) {
        n += 1;
      } else if (c < 0x800) {
        n += 2;
      } else if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
        n += 4;
        i++;
      } else {
        n += 3;
      }
    }
    return n;
  }

  /** Lines as the server counts them: LF characters, plus one if the text does not end in LF. */
  function countLines(s) {
    var n = 0;
    for (var i = s.indexOf('\n'); i !== -1; i = s.indexOf('\n', i + 1)) n++;
    return s.length > 0 && s.charAt(s.length - 1) !== '\n' ? n + 1 : n;
  }

  /** What the server stores of a Multiline value: no byte order mark at the start. */
  function withoutBom(s) {
    return s.charCodeAt(0) === 0xfeff ? s.slice(1) : s;
  }

  /** Whether the bytes are UTF-8 text without a NUL, the test of the server for "text". */
  function isUtf8Text(b) {
    var i = 0;
    var n = b.length;
    function cont(at, lo, hi) {
      return at < n && b[at] >= lo && b[at] <= hi;
    }
    while (i < n) {
      var x = b[i];
      if (x === 0) return false;
      if (x < 0x80) {
        i += 1;
      } else if (x >= 0xc2 && x <= 0xdf) {
        if (!cont(i + 1, 0x80, 0xbf)) return false;
        i += 2;
      } else if (x >= 0xe0 && x <= 0xef) {
        var lo = x === 0xe0 ? 0xa0 : 0x80;
        var hi = x === 0xed ? 0x9f : 0xbf;
        if (!cont(i + 1, lo, hi) || !cont(i + 2, 0x80, 0xbf)) return false;
        i += 3;
      } else if (x >= 0xf0 && x <= 0xf4) {
        var lo4 = x === 0xf0 ? 0x90 : 0x80;
        var hi4 = x === 0xf4 ? 0x8f : 0xbf;
        if (!cont(i + 1, lo4, hi4) || !cont(i + 2, 0x80, 0xbf) || !cont(i + 3, 0x80, 0xbf)) return false;
        i += 4;
      } else {
        return false;
      }
    }
    return true;
  }

  /** Standard base64 of the bytes, in chunks so that the argument lists stay short. */
  function toBase64(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += B64_CHUNK) {
      var part = bytes.subarray(i, i + B64_CHUNK);
      out += btoa(String.fromCharCode.apply(null, part));
    }
    return out;
  }

  // ---- the PEM scan: seraf-core's scan_pem, rule for rule --------------------------------

  /** The lines of a text without their line break (a CR before the LF goes too). */
  function linesOf(text) {
    var out = [];
    var at = 0;
    while (at < text.length) {
      var lf = text.indexOf('\n', at);
      var terminated = lf !== -1;
      var raw = text.slice(at, terminated ? lf : text.length);
      if (raw.charAt(raw.length - 1) === '\r') raw = raw.slice(0, -1);
      out.push({ text: raw, terminated: terminated });
      at = terminated ? lf + 1 : text.length;
    }
    return out;
  }

  /** The label of a `-----<which> X-----` line, or null (RFC 7468 boundary lines). */
  function boundaryLabel(line, which) {
    var t = trimWs(line);
    if (t.length < 10 || t.slice(0, 5) !== '-----' || t.slice(-5) !== '-----') return null;
    var inner = t.slice(5, -5);
    if (inner.slice(0, which.length + 1) !== which + ' ') return null;
    var label = inner.slice(which.length + 1);
    if (label === '') return null;
    for (var i = 0; i < label.length; i++) {
      var c = label.charCodeAt(i);
      if (c < 0x20 || c > 0x7e) return null;
    }
    var first = label.charAt(0);
    var last = label.charAt(label.length - 1);
    if (first === ' ' || first === '-' || last === ' ' || last === '-') return null;
    return label;
  }

  function isHeader(line) {
    return line.text.indexOf('Proc-Type:') === 0 || line.text.indexOf('DEK-Info:') === 0;
  }

  /** Whether the lines between BEGIN and END are base64, with the RFC 1421 headers allowed. */
  function bodyIsBase64(lines, from, to) {
    var at = from;
    if (at < to && isHeader(lines[at])) {
      var end = -1;
      for (var i = at; i < to; i++) {
        if (trimWs(lines[i].text) === '') {
          end = i;
          break;
        }
      }
      if (end === -1) return false;
      for (var j = at; j < end; j++) {
        if (!isHeader(lines[j])) return false;
      }
      at = end + 1;
    }
    var dataLen = 0;
    var padding = 0;
    for (var k = at; k < to; k++) {
      var text = trimEndWs(lines[k].text);
      if (trimWs(text) === '') continue;
      for (var m = 0; m < text.length; m++) {
        var ch = text.charAt(m);
        if (ch === '=') {
          padding++;
        } else if (padding === 0 && /[A-Za-z0-9+/]/.test(ch)) {
          dataLen++;
        } else {
          return false;
        }
      }
    }
    return dataLen > 0 && padding <= 2 && (dataLen + padding) % 4 === 0;
  }

  /** The warning codes that apply to a Multiline text. */
  function scanPem(text) {
    var lines = linesOf(text);
    var found = { 'private-key': false, 'no-final-newline': false, 'pem-invalid': false };
    var i = 0;
    while (i < lines.length) {
      var label = boundaryLabel(lines[i].text, 'BEGIN');
      if (label === null) {
        i++;
        continue;
      }
      // The block runs to the next END line, or stops short at the next BEGIN or the end.
      var j = i + 1;
      var endLabel = null;
      while (j < lines.length) {
        if (boundaryLabel(lines[j].text, 'BEGIN') !== null) break;
        var e = boundaryLabel(lines[j].text, 'END');
        if (e !== null) {
          endLabel = e;
          break;
        }
        j++;
      }
      var last;
      var parses;
      var next;
      if (endLabel !== null) {
        last = j;
        parses = endLabel === label && bodyIsBase64(lines, i + 1, j);
        next = j + 1;
      } else {
        last = j - 1;
        parses = false;
        next = j;
      }
      if (!parses) found['pem-invalid'] = true;
      if (/PRIVATE KEY$/.test(label)) found[lines[last].terminated ? 'private-key' : 'no-final-newline'] = true;
      i = next;
    }
    return found;
  }

  // ---- one form --------------------------------------------------------------------------

  function setUp(root) {
    var form = root.closest('form');
    var keyEl = form && form.querySelector('[name="key"]');
    var secured = form && form.querySelector('#s');
    var radios = form ? Array.prototype.slice.call(form.querySelectorAll('input[name="format"]')) : [];
    if (!form || !keyEl || !secured || radios.length !== 3) return null;

    var d = root.dataset;
    var stored = d.storedFormat; // "" for a new variable
    var isNew = d.new === 'true';
    var securedStored = d.securedStored === 'true';
    var maxValue = Number(d.maxValue);
    var maxFile = Number(d.maxFile);
    var maxLoad = Number(d.maxLoad);

    // Secured: the admin has touched the box (a form shown after a refusal counts), or only
    // this script ticked it, so that going back to Text may untick it again.
    var touched = d.afterError === 'true';
    var scriptTicked = false;
    // A press is going on somewhere on the page. Hiding the box moves everything below it, so a
    // press on Save would be released over something else and the click would be lost: a box
    // that loses the focus during a press is hidden when the press is over. (It also covers
    // Safari, which does not focus a button that is pressed.)
    var pressing = false;
    var leftDuringPress = false;
    // The file dialog of "Load from file" is open: the window blurs, which must not hide the box.
    var dialog = false;
    // The file being read, and a counter that lets a newer choice win over an older read.
    var reading = null;
    var readId = 0;
    // The same for "Load from file".
    var loading = null;
    var loadId = 0;

    function group(fmt) {
      var el = root.querySelector(':scope > [data-for="' + fmt + '"]');
      return {
        fmt: fmt,
        el: el,
        state: el.dataset.state,
        control: el.querySelector('[data-control]'),
        slot: el.querySelector(':scope > [data-slot="error"]'),
        errorText: el.querySelector(':scope > [data-slot="error"] [data-slot="error-text"]'),
        label: el.querySelector(':scope > label'),
        hint: el.querySelector('#vh-' + fmt),
        // The server or this script refused what the admin gave, and nothing took its place yet.
        refused: !el.querySelector(':scope > [data-slot="error"]').hidden,
        // Set by Replace: the stored value is kept unless a new one is given.
        replaced: false,
        // The server rendered the stored value (state "existing"): going back restores it.
        existingCapable: el.dataset.state === 'existing',
      };
    }

    var g = { text: group('text'), multiline: group('multiline'), file: group('file') };

    var ml = g.multiline;
    ml.ta = ml.control;
    ml.box = ml.el.querySelector('[data-slot="box"]');
    ml.mask = ml.el.querySelector('[data-slot="box-mask"]');
    ml.boxCount = ml.el.querySelector('[data-slot="box-count"]');
    ml.tools = ml.el.querySelector('[data-slot="tools"]');
    ml.showBtn = ml.el.querySelector('[data-action="show"]');
    ml.hideBtn = ml.el.querySelector('[data-action="hide"]');
    ml.loadBtn = ml.el.querySelector('[data-action="load"]');
    ml.count = ml.el.querySelector('[data-slot="count"]');
    ml.loadInput = ml.el.querySelector('[data-slot="load-input"]');
    ml.warnings = ml.el.querySelector('[data-slot="warnings"]');
    // What the server rendered for a stored value: restored when the box goes back to it.
    ml.initial = { maskHidden: ml.mask.hidden, countHidden: ml.boxCount.hidden, count: ml.boxCount.textContent };

    var fl = g.file;
    fl.input = fl.control;
    fl.pick = fl.el.querySelector('[data-slot="pick"]');
    fl.status = fl.el.querySelector('[data-slot="status"]');
    fl.box = fl.el.querySelector('[data-slot="box"]');
    fl.runner = fl.el.querySelector('[data-slot="runner"]');
    fl.command = fl.el.querySelector('[data-slot="runner-command"]');
    fl.b64 = fl.el.querySelector('[data-slot="b64"]');
    fl.name = fl.el.querySelector('[data-slot="name"]');
    fl.chosenName = '';

    // ---- texts and the error slot ----

    function note(name) {
      return d[name];
    }

    function chosen() {
      for (var i = 0; i < radios.length; i++) {
        if (radios[i].checked) return radios[i].value;
      }
      return 'text';
    }

    function showError(gr, text) {
      gr.errorText.textContent = text;
      gr.slot.hidden = false;
      gr.control.setAttribute('aria-invalid', 'true');
      var ids = (gr.control.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
      if (ids.indexOf(gr.slot.id) === -1) ids.push(gr.slot.id);
      gr.control.setAttribute('aria-describedby', ids.join(' '));
    }

    function refuse(gr, text) {
      showError(gr, text);
      gr.refused = true;
    }

    function clearError(gr) {
      gr.refused = false;
      if (gr.slot.hidden && !gr.control.hasAttribute('aria-invalid')) return;
      gr.errorText.textContent = '';
      gr.slot.hidden = true;
      gr.control.removeAttribute('aria-invalid');
      var ids = (gr.control.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
      gr.control.setAttribute('aria-describedby', ids.filter(function (x) { return x !== gr.slot.id; }).join(' '));
    }

    /** Gives the group's control the id `to`, and the error slot the matching id. */
    function renameIds(gr, to) {
      var oldId = gr.control.id;
      var oldErr = gr.slot.id;
      var newErr = to === 'v' ? 'v-error' : 'v-error-' + gr.fmt;
      if (oldId === to) return;
      gr.control.id = to;
      gr.slot.id = newErr;
      var ids = (gr.control.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
      gr.control.setAttribute('aria-describedby', ids.map(function (x) { return x === oldErr ? newErr : x; }).join(' '));
      Array.prototype.forEach.call(gr.el.querySelectorAll('label[for]'), function (l) {
        if (l.getAttribute('for') === oldId) l.setAttribute('for', to);
      });
      Array.prototype.forEach.call(gr.el.querySelectorAll('[aria-controls]'), function (b) {
        if (b.getAttribute('aria-controls') === oldId) b.setAttribute('aria-controls', to);
      });
    }

    // ---- hints ----

    function hintKey(fmt) {
      if (stored === '') return 'default';
      if (stored === fmt) return g[fmt].state === 'existing' ? 'existing' : 'default';
      if (fmt === 'file') return 'to-file';
      return stored === 'file' ? 'from-file' : 'switch';
    }

    /** Whether saving with nothing new would keep the stored value of this group. */
    function keepsStored(gr) {
      if (!gr.replaced || isNew || stored !== gr.fmt) return false;
      if (gr.fmt === 'multiline') return securedStored && gr.ta.value === '';
      return gr.fmt === 'file' && gr.b64.value === '';
    }

    function updateHints() {
      FORMATS.forEach(function (fmt) {
        var gr = g[fmt];
        var key = hintKey(fmt);
        var keys = [key];
        if (key === 'default' && keepsStored(gr)) keys.push('existing');
        if (fmt === 'multiline' && key === 'default' && secured.checked) keys.push('secured');
        Array.prototype.forEach.call(gr.hint.querySelectorAll('[data-hint]'), function (span) {
          span.hidden = keys.indexOf(span.dataset.hint) === -1;
        });
      });
    }

    // ---- the counter and the live warnings ----

    function counter(text) {
      var lines = countLines(text);
      var bytes = utf8Length(text);
      var l = lines === 1 ? note('linesOne') : fill(note('linesMany'), { n: lines });
      var b = bytes === 1 ? note('bytesOne') : fill(note('bytesMany'), { n: bytes });
      return l + note('counterJoin') + b;
    }

    function updateInfo() {
      var text = withoutBom(ml.ta.value);
      var line = counter(text);
      ml.count.textContent = line;
      if (ml.state === 'hidden') ml.boxCount.textContent = line;
      var found = ml.state === 'existing' ? {} : scanPem(text);
      var any = false;
      Array.prototype.forEach.call(ml.warnings.querySelectorAll('[data-warning]'), function (p) {
        var on = found[p.dataset.warning] === true;
        p.hidden = !on;
        any = any || on;
      });
      ml.warnings.hidden = !any;
    }

    // ---- showing each group in its state ----

    function renderMultiline(active) {
      var s = ml.state;
      var closed = s === 'hidden' || s === 'existing';
      ml.el.dataset.state = s;
      ml.box.hidden = !closed;
      ml.showBtn.hidden = s !== 'hidden';
      ml.tools.hidden = closed;
      ml.hideBtn.hidden = s !== 'shown';
      ml.ta.hidden = closed;
      if (s === 'existing') {
        ml.mask.hidden = ml.initial.maskHidden;
        ml.boxCount.hidden = ml.initial.countHidden;
        ml.boxCount.textContent = ml.initial.count;
      } else if (s === 'hidden') {
        ml.mask.hidden = true;
        ml.boxCount.hidden = false;
        ml.boxCount.textContent = ml.count.textContent;
      }
      if (active && s === 'existing') ml.ta.disabled = true;
    }

    function renderFile(active) {
      var s = fl.state;
      fl.el.dataset.state = s;
      fl.pick.hidden = s === 'existing';
      fl.box.hidden = s !== 'existing';
      if (active && s === 'existing') fl.input.disabled = true;
      var keyOk = KEY_RE.test(keyEl.value);
      fl.runner.hidden = !(s === 'existing' || (s === 'chosen' && keyOk));
    }

    /** Sets hidden and disabled of every group from the chosen format and each group's state. */
    function render(fmt) {
      FORMATS.forEach(function (f) {
        var gr = g[f];
        var active = f === fmt;
        gr.el.hidden = !active;
        // Everything in a group that is not shown is disabled, so that it is not sent.
        Array.prototype.forEach.call(gr.el.querySelectorAll('input, textarea, button'), function (c) {
          c.disabled = !active;
        });
        if (f === 'multiline') renderMultiline(active);
        if (f === 'file') renderFile(active);
      });
      updateHints();
    }

    function setMl(state) {
      ml.state = state;
      render(chosen());
      updateInfo();
    }

    function setFile(state) {
      fl.state = state;
      render(chosen());
    }

    // ---- the runner hint ----

    function updateRunner() {
      if (fl.state === 'chosen') {
        var keyOk = KEY_RE.test(keyEl.value);
        fl.runner.hidden = !keyOk;
        if (keyOk) {
          fl.command.textContent = fill(note('runnerCmd'), { key: keyEl.value, name: shellWord(fl.chosenName) });
        }
      }
    }

    // ---- the format ----

    function swapIds(fmt) {
      FORMATS.forEach(function (f) {
        if (f !== fmt) renderIdFor(f, 'v-' + f);
      });
      renderIdFor(fmt, 'v');
    }

    function renderIdFor(f, id) {
      renameIds(g[f], id);
    }

    function showFormat(fmt, byUser) {
      swapIds(fmt);
      if (byUser) {
        // Another choice: what was refused, or is still loading, is given up.
        dropLoad();
        if (reading) {
          clearChoice();
          fl.input.value = '';
          fl.status.textContent = note('noFile');
          fl.state = 'none';
        }
        FORMATS.forEach(function (f) {
          if (g[f].refused) clearError(g[f]);
        });
        // Back to a stored value that nothing was typed over: show it again.
        if (fmt === 'multiline' && ml.existingCapable && ml.ta.value === '') {
          ml.state = 'existing';
          ml.replaced = false;
        }
        if (fmt === 'file' && fl.existingCapable && fl.b64.value === '') {
          fl.state = 'existing';
          fl.replaced = false;
        }
        // A new variable: Multiline and File are secured unless the admin said otherwise.
        if (isNew && !touched) {
          if (fmt !== 'text' && !secured.checked) {
            secured.checked = true;
            scriptTicked = true;
          } else if (fmt === 'text' && scriptTicked) {
            secured.checked = false;
            scriptTicked = false;
          }
        }
      }
      render(fmt);
      updateInfo();
      updateRunner();
    }

    // ---- Load from file, into the Multiline box ----

    function dropLoad() {
      loadId++;
      loading = null;
    }

    function loadText(file) {
      dropLoad();
      clearError(ml);
      if (file.size > maxLoad) {
        refuse(ml, fill(note('errTooLarge'), { size: kibNumber(file.size) }));
        return;
      }
      var mine = loadId;
      loading = file.arrayBuffer().then(function (buf) {
        if (mine !== loadId) return false;
        loading = null;
        var text;
        try {
          text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
        } catch (e) {
          text = null;
        }
        if (text === null || text.indexOf('\u0000') !== -1) {
          refuse(ml, note('errNotText'));
          return false;
        }
        ml.ta.value = text;
        text = null;
        afterTextChange();
        if (utf8Length(withoutBom(ml.ta.value)) > maxValue) {
          refuse(ml, fill(note('errTooLarge'), { size: kibNumber(utf8Length(withoutBom(ml.ta.value))) }));
        }
        // Into a secured box straight to hidden.
        if (secured.checked && ml.ta.value !== '') {
          setMl('hidden');
          ml.showBtn.focus();
        } else {
          setMl('open');
          ml.ta.focus();
        }
        return true;
      }, function () {
        if (mine !== loadId) return false;
        loading = null;
        refuse(ml, note('errNotText'));
        return false;
      });
    }

    // ---- Choose a file ----

    function clearChoice() {
      readId++;
      reading = null;
      fl.b64.value = '';
      fl.name.value = '';
      fl.chosenName = '';
    }

    function refuseFile(text) {
      clearChoice();
      fl.input.value = '';
      fl.status.textContent = note('noFileAgain');
      setFile('none');
      refuse(fl, text);
    }

    function chooseFile(file) {
      clearChoice();
      clearError(fl);
      if (!file) {
        fl.status.textContent = note('noFile');
        setFile('none');
        updateHints();
        return;
      }
      var name = file.name;
      if (file.size === 0) return refuseFile(note('errFileEmpty'));
      if (file.size > maxFile) {
        return refuseFile(fill(note('errFileLarge'), { name: name, size: kibNumber(file.size) }));
      }
      var mine = ++readId;
      reading = file.arrayBuffer().then(function (buf) {
        if (mine !== readId) return false;
        var bytes = new Uint8Array(buf);
        fl.b64.value = toBase64(bytes);
        fl.name.value = name;
        fl.chosenName = name;
        var kind = isUtf8Text(bytes) ? note('kindText') : note('kindBinary');
        fl.status.textContent = fill(note('fileChosen'), { name: name, size: fill(note('kib'), { n: kibNumber(file.size) }), kind: kind });
        fl.replaced = false;
        setFile('chosen');
        updateRunner();
        reading = null;
        return true;
      }, function () {
        // The file could not be read: nothing is sent, and the picker asks again.
        if (mine !== readId) return false;
        clearChoice();
        fl.input.value = '';
        fl.status.textContent = note('noFileAgain');
        setFile('none');
        fl.refused = true;
        return false;
      });
    }

    // ---- events ----

    function afterTextChange() {
      updateInfo();
      updateHints();
    }

    function hideBox() {
      if (ml.state === 'shown' || ml.state === 'open') {
        if (secured.checked && ml.ta.value !== '' && chosen() === 'multiline') setMl('hidden');
      }
    }

    root.addEventListener('click', function (e) {
      var btn = e.target.closest('button[data-action]');
      if (!btn || btn.disabled) return;
      var act = btn.dataset.action;
      if (act === 'show') {
        setMl('shown');
        ml.ta.focus();
      } else if (act === 'hide') {
        setMl('hidden');
        ml.showBtn.focus();
      } else if (act === 'load') {
        dialog = true;
        ml.loadInput.click();
      } else if (act === 'replace' && btn.closest('[data-for]') === ml.el) {
        dropLoad();
        ml.replaced = true;
        ml.ta.value = '';
        clearError(ml);
        setMl('open');
        ml.ta.focus();
      } else if (act === 'replace') {
        fl.replaced = true;
        clearChoice();
        fl.input.value = '';
        fl.status.textContent = note('noFile');
        clearError(fl);
        setFile('none');
        fl.input.focus();
      }
    });

    root.addEventListener('input', function (e) {
      if (e.target === ml.ta) {
        dropLoad();
        clearError(ml);
        afterTextChange();
      } else if (e.target === g.text.control) {
        clearError(g.text);
      }
    });

    root.addEventListener('change', function (e) {
      if (e.target === fl.input) {
        chooseFile(fl.input.files && fl.input.files[0]);
      } else if (e.target === ml.loadInput) {
        dialog = false;
        var file = ml.loadInput.files && ml.loadInput.files[0];
        if (file) loadText(file);
        ml.loadInput.value = '';
      }
    });

    root.addEventListener('cancel', function (e) {
      if (e.target === ml.loadInput) dialog = false;
    }, true);

    // A pasted text with a line break inside it cannot be a Text value; the browser would drop
    // the breaks without a word.
    root.addEventListener('paste', function (e) {
      if (e.target !== g.text.control || !e.clipboardData) return;
      var pasted = e.clipboardData.getData('text').replace(/^[\r\n]+/, '').replace(/[\r\n]+$/, '');
      if (/[\r\n]/.test(pasted)) {
        e.preventDefault();
        refuse(g.text, note('errTextNewline'));
      }
    });

    // Focus leaving the Multiline group hides a secured box; a button of the group does not.
    ml.el.addEventListener('focusout', function (e) {
      if (dialog) return;
      if (e.relatedTarget && ml.el.contains(e.relatedTarget)) return;
      if (pressing) {
        leftDuringPress = true;
        return;
      }
      hideBox();
    });

    form.addEventListener('change', function (e) {
      var t = e.target;
      if (t.name === 'format' && t.type === 'radio') {
        showFormat(t.value, true);
      } else if (t === secured) {
        touched = true;
        scriptTicked = false;
        // Not secured: the value is not hidden any more.
        if (!secured.checked && (ml.state === 'hidden' || ml.state === 'shown')) setMl('open');
        updateHints();
      }
    });

    form.addEventListener('input', function (e) {
      if (e.target === keyEl) updateRunner();
    });

    /** Whether the value must not be sent; shows why, with the focus on the control. */
    function stopped(fmt) {
      if (fmt === 'multiline' && ml.state !== 'existing') {
        var bytes = utf8Length(withoutBom(ml.ta.value));
        if (bytes > maxValue) refuse(ml, fill(note('errTooLarge'), { size: kibNumber(bytes) }));
      }
      if (!g[fmt].refused) return false;
      // The box must be open to show where the error is.
      if (fmt === 'multiline' && ml.state === 'hidden') setMl('shown');
      g[fmt].control.focus();
      return true;
    }

    // ---- what the document-level listeners call ----

    var self = {
      form: form,
      startPress: function () {
        pressing = true;
      },
      endPress: function () {
        var left = leftDuringPress;
        pressing = false;
        leftDuringPress = false;
        if (left && !dialog && !ml.el.contains(document.activeElement)) hideBox();
      },
      endDialog: function () {
        dialog = false;
      },
      windowBlur: function () {
        if (!dialog) hideBox();
      },
      /** Called on htmx:confirm. Returns true when the request has been taken over. */
      confirm: function (e) {
        var fmt = chosen();
        var wait = fmt === 'file' ? reading : fmt === 'multiline' ? loading : null;
        if (wait) {
          e.preventDefault();
          wait.then(function (ok) {
            if (ok && live === self && chosen() === fmt && !stopped(fmt)) e.detail.issueRequest();
          });
          return;
        }
        if (stopped(fmt)) e.preventDefault();
      },
    };

    // First state: the server's markup, made consistent, with the counter and warnings.
    swapIds(chosen());
    render(chosen());
    updateInfo();
    return self;
  }

  // ---- the page --------------------------------------------------------------------------

  var seen = new WeakSet();

  function init(scope) {
    var root = scope.id === 'value-field' ? scope : scope.querySelector && scope.querySelector('#value-field');
    if (!root || seen.has(root)) return;
    seen.add(root);
    var made = setUp(root);
    if (made) live = made;
  }

  function release() {
    if (live) live.endPress();
  }

  // Mouse events, not pointer events: the focus moves on mousedown, which touch browsers send
  // after pointerup.
  document.addEventListener('mousedown', function (e) {
    if (live && e.button === 0) live.startPress();
  }, true);
  // Where a press can end. After the click that follows mouseup, so that the click still lands.
  ['mouseup', 'dragend', 'contextmenu'].forEach(function (type) {
    document.addEventListener(type, function () {
      setTimeout(release, 0);
    }, true);
  });
  // A press whose end was not seen (a native list may keep it) must not keep the box open. Only
  // a list's change: a textarea sends one when it loses the focus, in the middle of a press.
  document.addEventListener('keydown', release, true);
  document.addEventListener('change', function (e) {
    if (e.target instanceof HTMLSelectElement) release();
  }, true);
  window.addEventListener('blur', function () {
    if (live) live.windowBlur();
  });
  window.addEventListener('focus', function () {
    if (live) live.endDialog();
  });
  document.addEventListener('htmx:confirm', function (e) {
    if (live && e.detail && e.detail.elt === live.form) live.confirm(e);
  });
  document.addEventListener('htmx:load', function (e) {
    init(e.target);
  });
  init(document);
}());

/* The Lifetime section of the same form: its one line follows the controls, and a field the
 * browser refuses to send opens it. Folding itself is a <details>, without this script. */
(function () {
  'use strict';

  function line(life) {
    var on = life.querySelector('#en').checked;
    var picked = life.querySelector('[name="expiry"]:checked');
    var expiry = picked ? picked.value : 'none';
    var text = 'Expires in ' + expiry + ' days';
    if (expiry === 'none') text = 'No expiry';
    if (expiry === 'custom') {
      text = 'Expires ' + life.querySelector('#xd').value + ' ' + life.querySelector('#xt').value + ' UTC';
    }
    life.querySelector('#life-sum').textContent = (on ? 'Enabled' : 'Disabled') + ' \u00b7 ' + text;
  }

  // A date typed in part blocks the form, and cannot say so while it is not shown.
  function dates(life) {
    var custom = life.querySelector('#x-custom').checked;
    life.querySelector('#xd').disabled = !custom;
    life.querySelector('#xt').disabled = !custom;
  }

  function lifeOf(e) {
    return e.target.closest && e.target.closest('#life');
  }
  ['change', 'input'].forEach(function (type) {
    document.addEventListener(type, function (e) {
      var life = lifeOf(e);
      if (!life) return;
      line(life);
      dates(life);
    });
  });
  document.addEventListener('invalid', function (e) {
    var life = lifeOf(e);
    if (life) life.open = true;
  }, true);
})();
