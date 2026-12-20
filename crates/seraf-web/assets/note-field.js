/* seraf admin UI: the live count of the note field of the add and edit variable form (ADR 0028).
 *
 * First-party script, served at /static/note-field.js and loaded with `defer` on signed-in
 * pages only. No dependencies, no inline script, no eval. It works on the markup of
 * templates/variable_edit.html: the textarea #nt and the line #nt-count, whose data-template
 * holds the text with {n} in it. It writes that one line with textContent and nothing else:
 * it never blocks, cuts or changes what is typed, and never stores or logs it. Without the
 * script the page shows the count the server worked out.
 *
 * The count follows the four steps the server takes before it counts (seraf-core, note.rs):
 *   1. remove one leading U+FEFF;
 *   2. CRLF and a lone CR become LF;
 *   3. remove spaces, tabs and LF (only these three) at both ends;
 *   4. count Unicode code points.
 * So it never uses trim() or .length of the text: a composed s-cedilla counts 1, and an
 * emoji joined by U+200D counts each of its code points. The server decides what is accepted;
 * the browser only shows a number. tests/ui/fixtures/note-checks.json holds both answers.
 *
 * It listens on the document, so a form that htmx swaps in after a refusal needs no setup.
 */
(function () {
  'use strict';

  var START = /^[ \t\n]+/;
  var END = /[ \t\n]+$/;

  /** The number of code points of the note as the server stores it. */
  function count(raw) {
    var text = raw.charAt(0) === '\ufeff' ? raw.slice(1) : raw;
    text = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    text = text.replace(START, '').replace(END, '');
    return [...text].length;
  }

  /** Replaces {n} by the number; split and join, so that `$` means nothing. */
  function show(line, n) {
    var template = line.getAttribute('data-template') || '{n}';
    line.textContent = template.split('{n}').join(String(n));
  }

  document.addEventListener('input', function (e) {
    var field = e.target;
    if (!field || field.id !== 'nt') return;
    var line = document.getElementById('nt-count');
    if (line) show(line, count(field.value));
  });
})();
