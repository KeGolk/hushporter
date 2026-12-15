// RT-10: remembers the last login field the person reached with their own hands: a click or a key, as the browser
// marks it (isTrusted; a page's own dispatchEvent and el.focus() never qualify on their own). It lives in the
// extension's isolated world, which the page cannot read; the fill reads it there. Nothing else is recorded.
(() => {
  let keyAt = 0;
  const field = e => {
    const el = e.composedPath ? e.composedPath()[0] : e.target;
    if (el instanceof HTMLInputElement) return el;
    // A click on a field's own label (floating labels sit on top of the field) is a click on that field.
    const label = el instanceof Element ? el.closest("label") : null;
    return label && label.control instanceof HTMLInputElement ? label.control : null;
  };
  const note = el => { if (el) self.__hushporterFocus = { el, t: Date.now() }; };
  addEventListener("pointerdown", e => { if (e.isTrusted) note(field(e)); }, true);
  addEventListener("keydown", e => { if (!e.isTrusted) return; keyAt = Date.now(); note(field(e)); }, true);
  // Tab into a field: the key lands on the field before it, then focus moves. Only right after a real key.
  addEventListener("focusin", e => { if (e.isTrusted && Date.now() - keyAt < 500) note(field(e)); }, true);
})();
