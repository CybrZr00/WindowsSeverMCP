// Page snapshot for an agent: headings, text, tables and every visible interactive element, each
// interactive element tagged with a ref (data-smcp-ref) that browser_click / browser_type use.
// Password values are never returned. Refs are reassigned on every snapshot.
(maxChars) => {
  const interactiveSelector = 'a[href],button,input,select,textarea,summary,[role=button],[role=link],[role=checkbox],[role=radio],' +
    '[role=menuitem],[role=tab],[role=switch],[role=option],[role=combobox],[contenteditable=""],[contenteditable=true]';
  const out = [];
  let refs = 0;
  let length = 0;
  let truncated = false;

  document.querySelectorAll('[data-smcp-ref]').forEach(e => e.removeAttribute('data-smcp-ref'));

  const clean = (s, n = 200) => {
    s = (s || '').replace(/\s+/g, ' ').trim();
    return s.length > n ? s.slice(0, n) + '…' : s;
  };

  const visible = (el) => {
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') return false;
    if (style.display === 'contents') return true;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const push = (line) => {
    if (truncated || !line) return;
    if (length + line.length > maxChars) {
      truncated = true;
      out.push('… (snapshot truncated; use browser_get_text or scroll with browser_press_key)');
      return;
    }
    out.push(line);
    length += line.length + 1;
  };

  const labelFor = (el) => {
    const aria = el.getAttribute('aria-label');
    if (aria) return aria;
    const by = el.getAttribute('aria-labelledby');
    if (by) {
      const text = by.split(/\s+/).map(id => document.getElementById(id)?.innerText || '').join(' ');
      if (text.trim()) return text;
    }
    if (el.id) {
      const label = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (label) return label.innerText;
    }
    const parent = el.closest('label');
    if (parent) return parent.innerText;
    return el.getAttribute('placeholder') || el.getAttribute('title') || el.getAttribute('alt') || el.getAttribute('name') || '';
  };

  const roleOf = (el) => {
    const explicit = el.getAttribute('role');
    if (explicit) return explicit;
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') return 'link';
    if (tag === 'button' || tag === 'summary') return 'button';
    if (tag === 'select') return el.multiple ? 'listbox' : 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'input') {
      const type = (el.getAttribute('type') || 'text').toLowerCase();
      return ({ checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button', image: 'button', range: 'slider',
        file: 'file', password: 'password', search: 'searchbox', number: 'spinbutton', hidden: 'hidden' })[type] || 'textbox';
    }
    if (el.isContentEditable) return 'textbox';
    return tag;
  };

  const describe = (el) => {
    const role = roleOf(el);
    if (role === 'hidden') return null;
    const ref = 'e' + (++refs);
    el.setAttribute('data-smcp-ref', ref);
    const name = clean(role === 'link' || role === 'button' ? (el.innerText || labelFor(el) || el.value) : labelFor(el), 120);
    let line = `[${ref}] ${role}${name ? ` "${name}"` : ''}`;
    if (role === 'password') line += el.value ? ' value=*** (filled)' : ' (empty)';
    else if ((role === 'textbox' || role === 'searchbox' || role === 'spinbutton') && 'value' in el) line += ` value="${clean(el.value, 80)}"`;
    if (role === 'checkbox' || role === 'radio' || role === 'switch') line += (el.checked || el.getAttribute('aria-checked') === 'true') ? ' checked' : ' unchecked';
    if ((role === 'combobox' || role === 'listbox') && el.options) {
      const options = Array.from(el.options);
      const selected = options.filter(o => o.selected).map(o => clean(o.label, 40));
      line += ` selected="${selected.join(', ')}" options=[${options.slice(0, 15).map(o => clean(o.label, 30)).join(' | ')}${options.length > 15 ? ' | …' : ''}]`;
    }
    if (role === 'link') {
      const href = el.getAttribute('href');
      if (href && !href.startsWith('javascript:')) line += ` -> ${clean(href, 100)}`;
    }
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') line += ' (disabled)';
    return line;
  };

  const renderTable = (table) => {
    const rows = Array.from(table.rows);
    push('table:');
    for (const row of rows.slice(0, 80)) {
      const cells = Array.from(row.cells).map(cell => {
        const controls = Array.from(cell.querySelectorAll(interactiveSelector)).filter(visible).map(describe).filter(Boolean);
        const text = clean(cell.innerText, 80);
        return controls.length ? `${text} ${controls.join(' ')}`.trim() : text;
      });
      push('| ' + cells.join(' | ') + ' |');
    }
    if (rows.length > 80) push(`… ${rows.length - 80} more rows`);
  };

  const structural = interactiveSelector + ',h1,h2,h3,h4,h5,h6,table,iframe';

  const walk = (el) => {
    if (truncated) return;
    const tag = el.tagName.toLowerCase();
    if (['script', 'style', 'noscript', 'template', 'svg', 'head', 'meta', 'link'].includes(tag)) return;
    if (el !== document.body && !visible(el)) return;
    if (/^h[1-6]$/.test(tag)) { push(`${'#'.repeat(Number(tag[1]))} ${clean(el.innerText)}`); return; }
    if (tag === 'table') { renderTable(el); return; }
    if (tag === 'iframe') { push(`[frame ${clean(el.getAttribute('src') || '', 80)}: contents not shown]`); return; }
    if (el.matches(interactiveSelector)) { push(describe(el)); return; }
    if (!el.querySelector(structural)) { push(clean(el.innerText, 400)); return; }
    // Mixed container: keep its own loose text (e.g. "Name:" before an input), then its children.
    push(clean(Array.from(el.childNodes).filter(n => n.nodeType === Node.TEXT_NODE).map(n => n.textContent).join(' '), 300));
    for (const child of el.children) walk(child);
  };

  walk(document.body);
  return { title: document.title, url: location.href, text: out.join('\n'), truncated };
}
