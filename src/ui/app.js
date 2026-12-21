(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  const api = '/-/api/pastes';
  const home = '/-/pastes';
  const view = '/-/view';
  const encodePath = path => path.split('/').map(encodeURIComponent).join('/');
  const workspace = document.querySelector('.workspace');
  const mobile = matchMedia('(max-width: 800px)');
  const date = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' });
  const shortDate = new Intl.DateTimeFormat('zh-CN', { month: 'numeric', day: 'numeric' });
  const encoder = new TextEncoder();
  const languageNames = new Map(Object.entries({
    yaml: 'YAML', json: 'JSON', toml: 'TOML', ini: 'INI', list: 'List', text: '纯文本',
    javascript: 'JavaScript', typescript: 'TypeScript', python: 'Python', rust: 'Rust', go: 'Go',
    shell: 'Shell', sql: 'SQL', java: 'Java', c: 'C', cpp: 'C++', css: 'CSS', html: 'HTML',
    xml: 'XML', markdown: 'Markdown', ruby: 'Ruby', php: 'PHP',
  }));
  const aliases = new Map(Object.entries({
    yml: 'yaml', conf: 'ini', cfg: 'ini', txt: 'text', plaintext: 'text', js: 'javascript',
    mjs: 'javascript', ts: 'typescript', py: 'python', rs: 'rust', sh: 'shell', bash: 'shell',
    zsh: 'shell', 'c++': 'cpp', md: 'markdown', rb: 'ruby',
  }));
  const suggestedLanguage = path => {
    const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase();
    return aliases.get(ext) || (languageNames.has(ext) ? ext : 'text');
  };
  const language = file => {
    const name = file.language.toLowerCase();
    if (!name || (file.managed && name === 'text')) return suggestedLanguage(file.path);
    return aliases.get(name) || name;
  };
  const label = file => file.title || file.path.split('/').pop();
  const latest = (a, b) => b.updated - a.updated;
  const sorts = {
    updated: latest,
    title: (a, b) => label(a).localeCompare(label(b), 'zh-CN'),
    bytes: (a, b) => b.bytes - a.bytes,
  };
  let items = [];
  let maxBytes;
  let selected;
  let current;
  let token = '';
  let draft;
  let operation;
  let saving = false;
  let lastURL = location.href;
  let toastTimer;

  function notify(text) {
    $('toast').textContent = text;
    $('toast').hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { $('toast').hidden = true; }, 2800);
  }

  function fileSize(n) {
    if (n < 1024) return `${n} B`;
    const unit = n < 1048576 ? 1024 : 1048576;
    return `${Number((n / unit).toFixed(1))} ${unit === 1024 ? 'KiB' : 'MiB'}`;
  }

  function timestamp(element, seconds, compact) {
    const time = new Date(seconds * 1000);
    const minutes = Math.floor((Date.now() - time) / 60000);
    element.dateTime = time.toISOString();
    element.title = date.format(time);
    if (!compact) element.textContent = `更新于 ${element.title}`;
    else if (minutes < 1) element.textContent = '刚刚';
    else if (minutes < 60) element.textContent = `${minutes} 分钟前`;
    else if (minutes < 1440) element.textContent = `${Math.floor(minutes / 60)} 小时前`;
    else element.textContent = shortDate.format(time);
  }

  function icon(file) {
    switch (language(file)) {
      case 'yaml': case 'toml': case 'ini': return 'config';
      case 'json': return 'braces';
      case 'shell': return 'terminal';
      case 'list': return 'list';
      case 'text': case 'markdown': return file.path.endsWith('.list') ? 'list' : 'file';
      default: return 'code';
    }
  }

  function renderList() {
    const search = $('search').value.toLowerCase().trim();
    const links = document.createDocumentFragment();
    let count = 0;
    const order = $('sort-by').value;
    const sorted = order === 'updated' ? items : [...items].sort(sorts[order]);
    for (const file of sorted) {
      const name = language(file);
      if (search && ![file.title, file.path, file.language, languageNames.get(name) || name]
        .some(value => value.toLowerCase().includes(search))) continue;
      const link = $('item').content.firstElementChild.cloneNode(true);
      link.href = view + encodePath(file.path);
      link.title = `${label(file)} · ${file.path}`;
      link.dataset.path = file.path;
      if (file.path === selected) link.setAttribute('aria-current', 'page');
      const kind = icon(file);
      link.querySelector('.badge').classList.add(kind);
      link.querySelector('use').setAttribute('href', `#${kind}`);
      link.querySelector('strong').textContent = label(file);
      link.querySelector('code').textContent = file.path;
      timestamp(link.querySelector('time'), file.updated, true);
      links.append(link);
      count++;
    }
    $('items').replaceChildren(links);
    $('count').textContent = count;
    $('total').textContent = `共 ${items.length} 项 · ${fileSize(items.reduce((n, file) => n + file.bytes, 0))}`;
    $('list-state').hidden = count > 0;
    $('list-state').textContent = items.length ? '没有匹配的文本，试试其他关键词' : '文本库为空，点击「新建文本」开始';
  }

  // The scanner only emits text nodes and a fixed set of span classes. Keep long lines plain.
  const tokens = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`|\/\/|\/\*|--|[;#]|[A-Za-z_$][\w$]*|\b(?:0x[\da-fA-F]+|\d+(?:\.\d+)?(?:[Ee][+-]?\d+)?)\b|[-+*%=<>!&|?:]+/g;
  const keywords = new Set(('as async await break case catch class const continue def do else enum export extends fn for from function if impl import in interface let match mod mut new of pass pub raise return self static struct switch this throw try type use var while with yield and or not then fi done echo select where join by order group insert into create table update delete values').split(' '));
  const literals = new Set(['false', 'true', 'null', 'none', 'undefined', 'yes', 'no', 'on', 'off']);
  const hashComments = new Set(['yaml', 'toml', 'ini', 'list', 'shell', 'python', 'ruby']);
  const configs = new Set(['yaml', 'toml', 'ini']);
  const plain = new Set(['text', 'markdown']);
  function paintLine(row, text, lang, state) {
    if (plain.has(lang) || text.length > 4096) {
      row.textContent = text;
      return;
    }
    let pos = 0;
    function paint(start, end, kind) {
      if (start > pos) row.append(text.slice(pos, start));
      const span = document.createElement('span');
      span.className = kind;
      span.textContent = text.slice(start, end);
      row.append(span);
      pos = end;
    }
    if (configs.has(lang)) {
      const field = /^\s*(?:-\s+)?([\w.\u0080-\uffff-]+)\s*[:=]/.exec(text);
      if (field) {
        const start = text.indexOf(field[1]);
        paint(start, start + field[1].length, 'property');
      } else if (lang !== 'yaml' && /^\s*\[.*\]\s*$/.test(text)) {
        paint(0, text.length, 'keyword');
        return;
      }
    }
    if (lang === 'list' && /^[A-Za-z][\w-]*,/.test(text)) {
      paint(0, text.indexOf(','), 'keyword');
      paint(pos + 1, text.length, 'string');
      return;
    }
    if (state.comment) {
      const end = text.indexOf('*/');
      paint(0, end < 0 ? text.length : end + 2, 'comment');
      if (end < 0) return;
      state.comment = false;
    }
    tokens.lastIndex = pos;
    let match;
    while ((match = tokens.exec(text))) {
      const word = match[0];
      const start = match.index;
      const end = tokens.lastIndex;
      if ((word === '#' && hashComments.has(lang) && (!start || /\s/.test(text[start - 1]))) ||
          (word === ';' && lang === 'ini') || (word === '--' && lang === 'sql') ||
          (word === '//' && !hashComments.has(lang) && text[start - 1] !== ':')) {
        paint(start, text.length, 'comment');
        return;
      }
      if (word === '/*' && !hashComments.has(lang)) {
        const close = text.indexOf('*/', end);
        state.comment = close < 0;
        paint(start, state.comment ? text.length : close + 2, 'comment');
        tokens.lastIndex = pos;
        continue;
      }
      const lower = word.toLowerCase();
      let kind;
      if (/["'`]/.test(word[0])) kind = /^\s*:/.test(text.slice(end)) ? 'property' : 'string';
      else if (/\d/.test(word[0]) || literals.has(lower)) kind = 'literal';
      else if (configs.has(lang) && /^[\w$]/.test(word)) kind = 'string';
      else if (keywords.has(lower)) kind = 'keyword';
      else if (text[end] === '(') kind = 'function';
      else if (text[end] === ':') kind = 'property';
      else if (/^[-+*%=<>!&|?:]/.test(word)) kind = 'operator';
      if (kind) paint(start, end, kind);
    }
    if (pos < text.length) row.append(text.slice(pos));
  }

  // Paginate by both line count and character count, including single-line minified files.
  let pages = [];
  let pageIndex = 0;
  function indexContent(text) {
    pages = [{ start: 0, line: 1 }];
    const breaks = /\r\n?|\n/g;
    let line = 1;
    let start = 0;
    while (start < text.length) {
      const found = breaks.exec(text);
      const end = found ? breaks.lastIndex : text.length;
      const page = pages.at(-1);
      if (start > page.start && (line - page.line >= 500 || end - page.start > 65536)) {
        pages.push({ start, line });
      }
      while (end - start > 65536) {
        start += 65536;
        if (/^[\udc00-\udfff\n]$/.test(text[start])) start--;
        pages.push({ start, line });
      }
      start = end;
      if (start < text.length) line++;
    }
    $('lines').textContent = `${line.toLocaleString('zh-CN')} 行`;
    $('content').classList.toggle('wide', line >= 10000);
    $('pages').hidden = pages.length === 1;
    showPage(0);
  }

  function showPage(index) {
    pageIndex = index;
    const page = pages[index];
    const lines = current.content.slice(page.start, pages[index + 1]?.start).split(/\r\n?|\n/);
    if (lines.length > 1 && !lines.at(-1)) lines.pop();
    const fragment = document.createDocumentFragment();
    const lang = language(current);
    const state = {};
    for (const [i, text] of lines.entries()) {
      const row = document.createElement('span');
      row.className = 'line';
      row.dataset.line = page.line + i;
      paintLine(row, text, lang, state);
      fragment.append(row);
    }
    $('content').replaceChildren(fragment);
    $('source').scrollTo(0, 0);
    $('page-info').textContent = `第 ${index + 1} / ${pages.length} 页`;
    $('prev-page').disabled = index === 0;
    $('next-page').disabled = index === pages.length - 1;
  }

  function showFile(file) {
    current = file;
    $('state').hidden = true;
    $('preview').hidden = false;
    $('title').textContent = label(file);
    document.title = `${label(file)} · RouteHub`;
    $('managed').hidden = !file.managed;
    $('delete').hidden = file.managed;
    $('path').textContent = file.path;
    $('size').textContent = fileSize(file.bytes);
    $('language').textContent = languageNames.get(language(file)) || file.language;
    timestamp($('modified'), file.updated, false);
    $('raw').href = $('download-file').href = location.origin + encodePath(file.path);
    $('download-file').download = file.path.split('/').pop();
    indexContent(file.content);
  }

  function showState(message, retry = false) {
    current = null;
    $('preview').hidden = true;
    $('content').replaceChildren();
    $('state').hidden = false;
    $('state-title').textContent = message;
    $('retry').hidden = !retry;
    document.title = '文本库 · RouteHub';
  }

  async function request(url, options) {
    // A bookmark can carry Basic credentials. Fetch rejects URLs that inherit them.
    const response = await fetch(new URL(url, location.origin), { cache: 'no-store', redirect: 'error', ...options });
    if (response.status === 204) return;
    if (!response.ok) {
      const body = await response.json().catch(() => null);
      throw Object.assign(new Error(body?.error || `HTTP ${response.status}`), { status: response.status });
    }
    return response.json();
  }

  function errorMessage(error) {
    switch (error.status) {
      case 401: return '访问凭据失效，请重新登录。';
      case 403: return '写入令牌无效或无权限，请重新输入。';
      case 404: return '找不到此文本，可能已被删除。';
      case 412: return operation === 'save' && !draft?.file
        ? '路径已存在，请返回更换文件名。' : '文本已被其他人修改，请先保留你的修改，再刷新文本库。';
      case 413: return `正文不能超过 ${fileSize(maxBytes)}。`;
      case 422: return `请检查输入。${error.message}`;
      case 503: return '服务繁忙，请稍后重试。';
      default: return error.status ? `请求失败。${error.message}` : '无法连接服务，请检查网络后重试。';
    }
  }

  function locationPath() {
    if (!location.pathname.startsWith(view + '/')) return null;
    const path = location.pathname.slice(view.length);
    try { return decodeURIComponent(path); } catch { return path; }
  }

  // Wait for one authenticated read to settle before starting the next. Skip obsolete clicks.
  let reads = Promise.resolve();
  let revision = 0;
  function select(path, refresh = false) {
    const number = ++revision;
    workspace.classList.toggle('viewing', !!path);
    selected = path || items[0]?.path;
    for (const link of $('items').children) {
      if (link.dataset.path === selected) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    if (!refresh && selected === current?.path && current) return;
    showState('正在加载…');
    reads = reads.then(async () => {
      if (number !== revision) return;
      try {
        if (refresh || !maxBytes) {
          $('refresh').disabled = true;
          const data = await request(api);
          if (number !== revision) return;
          items = data.items.sort(latest);
          maxBytes = data.max_bytes;
          $('new').disabled = false;
          selected = path || items[0]?.path;
          renderList();
        }
        if (!selected) return showState('新建一份文本，即可在这里预览');
        const file = await request(api + encodePath(selected));
        if (number !== revision) return;
        showFile(file);
        if (path && mobile.matches) $('title').focus();
      } catch (error) {
        if (number !== revision) return;
        const message = errorMessage(error);
        if (!maxBytes) {
          $('list-state').textContent = message;
          $('list-state').hidden = false;
        } else if (!path && mobile.matches) notify(message);
        showState(message, true);
      } finally {
        $('refresh').disabled = false;
      }
    });
  }

  function navigate(path) {
    const url = path ? view + encodePath(path) : home;
    if (location.pathname !== url) history.pushState(null, '', url);
    lastURL = location.href;
    select(path);
  }

  async function copy(text, message) {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(text);
      } else {
        const area = document.createElement('textarea');
        area.value = text;
        const focus = document.activeElement;
        document.body.append(area);
        area.select();
        try {
          if (!document.execCommand('copy')) throw new Error('copy');
        } finally {
          area.remove();
          focus.focus();
        }
      }
      notify(message);
    } catch {
      notify('复制失败，请检查剪贴板权限');
    }
  }

  function remember(value) {
    token = value;
    $('token').value = '';
    $('forget').hidden = !token;
    $('private').hidden = !!token;
  }

  const body = $('draft-content');
  const title = $('draft-title');
  const lang = $('draft-language');
  const slug = $('slug');
  for (const name of languageNames.keys()) $('languages').append(new Option(name));

  function openEditor(file) {
    $('draft').reset();
    $('editor-title').textContent = file ? '编辑文本' : '新建文本';
    title.disabled = lang.disabled = !!file?.managed;
    title.value = file?.title || '';
    lang.value = file?.language || '';
    slug.disabled = $('new-path').hidden = !!file;
    $('fixed-path').hidden = !file;
    $('fixed-path').textContent = file ? file.path + (file.managed ? ' · 托管文本，仅可编辑正文' : '') : '';
    body.value = file?.content || '';
    const ending = file?.content.match(/\r\n?|\n/)?.[0] || '\n';
    const mixed = file && file.content.includes('\r') && (
      /(?<!\r)\n/.test(file.content) || (file.content.includes('\r\n') && /\r(?!\n)/.test(file.content))
    );
    draft = { file, original: body.value, ending, mixed };
    $('edit-error').hidden = true;
    updateSize();
    $('editor').showModal();
    (file ? body : slug).focus();
  }

  function dirty() {
    return draft && (body.value !== draft.original || title.value !== (draft.file?.title || '') ||
      lang.value !== (draft.file?.language || '') || slug.value !== '');
  }

  // Textareas normalize all line endings to LF. Preserve the original file on metadata-only edits.
  function content() {
    const value = body.value;
    if (draft.file && value === draft.original) return draft.file.content;
    if (draft.mixed) {
      const endings = draft.file.content.matchAll(/\r\n?|\n/g);
      return value.replace(/\n/g, () => endings.next().value?.[0] || draft.ending);
    }
    return draft.ending === '\n' ? value : value.replaceAll('\n', draft.ending);
  }

  function updateSize() {
    const bytes = encoder.encode(content()).length;
    $('bytes').textContent = bytes > maxBytes ? `超出 ${fileSize(bytes - maxBytes)}` : `${fileSize(bytes)} / ${fileSize(maxBytes)}`;
    $('bytes').classList.toggle('exceeded', bytes > maxBytes);
    $('save').disabled = !body.value.trim() || bytes > maxBytes;
  }

  function closeEditor() {
    $('editor').close();
    $('draft').reset();
    draft = null;
  }

  function requestClose() {
    if (dirty()) ask('discard');
    else closeEditor();
  }

  function ask(action) {
    operation = action;
    const deleting = action === 'delete';
    const discard = action === 'discard';
    $('confirm-title').textContent = deleting ? '删除文本' : discard ? '放弃修改' : '保存文本';
    $('description').textContent = deleting ? `确定删除「${label(current)}」(${current.path})？原文链接会立即失效，服务器保留上一版备份。`
      : discard ? '尚有未保存的修改，确定关闭编辑器吗？' : `写入 ${draft.file?.path || '/p/' + slug.value}`;
    $('token').disabled = $('credential').hidden = !!token || discard;
    $('accept').textContent = deleting ? '确认删除' : discard ? '放弃修改' : '确认保存';
    $('accept').classList.toggle('danger', deleting || discard);
    $('auth-error').hidden = true;
    $('confirm').showModal();
    ($('credential').hidden ? $('cancel') : $('token')).focus();
  }

  function buildWrite() {
    const headers = { Authorization: `Bearer ${token || $('token').value.trim()}` };
    if (operation === 'delete') {
      headers['If-Match'] = current.etag;
      return request(api + encodePath(current.path), { method: 'DELETE', headers });
    }
    const file = draft.file;
    const path = file?.path || '/p/' + slug.value;
    const query = new URLSearchParams();
    if (!file?.managed) {
      query.set('title', title.value.trim() || path.split('/').pop());
      query.set('language', lang.value || suggestedLanguage(path));
    }
    if (file) headers['If-Match'] = file.etag;
    else headers['If-None-Match'] = '*';
    headers['Content-Type'] = 'text/plain; charset=utf-8';
    return request(api + encodePath(path) + (file?.managed ? '' : `?${query}`), {
      method: 'PUT', headers, body: content(),
    });
  }

  async function submitWrite() {
    if (saving) return;
    const deleting = operation === 'delete';
    saving = true;
    $('accept').disabled = $('cancel').disabled = $('token').readOnly = true;
    $('draft').inert = true;
    $('edit-error').hidden = $('auth-error').hidden = true;
    try {
      const meta = await buildWrite();
      remember(token || $('token').value.trim());
      $('confirm').close();
      $('search').value = '';
      if (deleting) {
        items = items.filter(item => item.path !== current.path);
        renderList();
        navigate(null);
        notify('文本已删除');
      } else {
        const text = content();
        closeEditor();
        items = [meta, ...items.filter(item => item.path !== meta.path)].sort(latest);
        selected = meta.path;
        renderList();
        showFile({ ...meta, content: text });
        navigate(meta.path);
        $('items').querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest' });
        notify('文本已保存');
      }
    } catch (error) {
      if (error.status === 403) {
        remember('');
        if (!$('confirm').open) ask(operation);
        $('credential').hidden = $('token').disabled = false;
        $('token').focus();
      }
      const alert = $($('confirm').open ? 'auth-error' : 'edit-error');
      alert.textContent = errorMessage(error);
      alert.hidden = false;
    } finally {
      saving = false;
      $('accept').disabled = $('cancel').disabled = $('token').readOnly = false;
      $('draft').inert = false;
    }
  }

  $('draft').addEventListener('submit', event => {
    event.preventDefault();
    if (!title.disabled && [...title.value.trim()].length > 128) {
      $('edit-error').textContent = '标题最多可输入 128 个字符。';
      $('edit-error').hidden = false;
      title.focus();
      return;
    }
    operation = 'save';
    if (token) submitWrite();
    else ask(operation);
  });
  $('authorize').addEventListener('submit', event => {
    event.preventDefault();
    if (operation === 'discard') {
      $('confirm').close();
      closeEditor();
    } else submitWrite();
  });
  $('confirm').addEventListener('cancel', event => { if (saving) event.preventDefault(); });
  $('confirm').addEventListener('close', () => { $('token').value = ''; });
  $('cancel').onclick = () => $('confirm').close();
  $('editor').addEventListener('cancel', event => {
    event.preventDefault();
    if (!saving) requestClose();
  });
  $('close-editor').onclick = $('cancel-edit').onclick = requestClose;
  $('new').onclick = () => openEditor(null);
  $('edit').onclick = () => openEditor(current);
  $('delete').onclick = () => ask('delete');
  $('forget').onclick = () => { remember(''); notify('已忘记写入令牌'); };
  body.oninput = updateSize;
  body.onpaste = event => {
    if (!draft.file && !body.value) draft.ending = event.clipboardData.getData('text').match(/\r\n?|\n/)?.[0] || '\n';
  };
  $('search').oninput = $('sort-by').onchange = () => { if (maxBytes) renderList(); };
  $('retry').onclick = $('refresh').onclick = () => select(locationPath(), true);
  $('copy-link').onclick = () => copy($('raw').href, '已复制原文链接');
  $('copy-code').onclick = () => copy(current.content, '已复制完整内容');
  $('toggle-wrap').onclick = () => {
    $('toggle-wrap').setAttribute('aria-pressed', $('source').classList.toggle('wrap'));
  };
  $('prev-page').onclick = () => showPage(pageIndex - 1);
  $('next-page').onclick = () => showPage(pageIndex + 1);
  document.addEventListener('click', event => {
    const link = event.target.closest('a.item, a.brand, #back');
    if (!link || event.button || event.altKey || event.metaKey || event.ctrlKey || event.shiftKey) return;
    event.preventDefault();
    navigate(link.dataset.path);
    if (!link.dataset.path) $('search').focus();
  });
  document.addEventListener('keydown', event => {
    if (event.isComposing || $('confirm').open) return;
    if (draft) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 's') {
        event.preventDefault();
        if (!saving && !$('save').disabled) $('draft').requestSubmit();
      }
      return;
    }
    if (event.key === '/' && !event.metaKey && !event.ctrlKey && !event.altKey && event.target !== $('search')) {
      event.preventDefault();
      if (mobile.matches && locationPath()) navigate(null);
      $('search').focus();
    }
  });
  window.addEventListener('beforeunload', event => {
    if (!dirty() && !saving) return;
    event.preventDefault();
    event.returnValue = true;
  });
  window.addEventListener('popstate', () => {
    if (saving || (dirty() && !window.confirm('尚有未保存的修改，确定放弃吗？'))) {
      history.pushState(null, '', lastURL);
      return;
    }
    $('confirm').close();
    if (draft) closeEditor();
    lastURL = location.href;
    select(locationPath());
  });
  window.addEventListener('pagehide', () => remember(''));
  select(locationPath(), true);
})();
