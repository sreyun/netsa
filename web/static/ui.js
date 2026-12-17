// 应用内交互组件（见 docs/ui-guidelines.md）：提示（toast）与对话框（提示、确认、输入、表单），替代浏览器原生的
// alert / confirm / prompt。所有文字用 textContent 渲染，不拼接 HTML；对话框可用键盘操作（Enter 确认、Esc 取消），
// 打开时焦点进入对话框、关闭后回到原来的位置。
'use strict';

const ui = (() => {
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  // ---- 提示：操作结果，右上角，4 秒后消失（错误 7 秒），可点击关闭
  let stack = null;
  function toast(text, kind = 'ok') {
    if (!stack) {
      stack = el('div', 'toast-stack');
      stack.setAttribute('role', 'status');
      stack.setAttribute('aria-live', 'polite');
      document.body.appendChild(stack);
    }
    const t = el('div', 'toast toast-' + kind);
    t.appendChild(el('span', 'toast-ico', { ok: '✓', err: '!', warn: '!', info: 'i' }[kind] || 'i'));
    t.appendChild(el('span', 'toast-text', String(text ?? '')));
    const close = () => { t.classList.add('out'); setTimeout(() => t.remove(), 200); };
    t.addEventListener('click', close);
    stack.appendChild(t);
    while (stack.children.length > 4) stack.firstChild.remove();
    setTimeout(close, kind === 'err' ? 7000 : 4000);
  }

  // ---- 对话框
  let open = null;
  function dialog({ title, message, fields = [], ok = '确定', cancel = '取消', danger = false, wide = false }) {
    if (open) open.cancel();
    return new Promise((resolve) => {
      const back = document.activeElement;
      const mask = el('div', 'modal-mask ui-mask');
      const box = el('div', 'modal ui-dialog' + (wide ? ' wide' : ''));
      box.setAttribute('role', 'dialog');
      box.setAttribute('aria-modal', 'true');
      const head = el('div', 'modal-head');
      const h = el('h3', null, title || '提示');
      h.id = 'uiDlgTitle';
      box.setAttribute('aria-labelledby', h.id);
      head.appendChild(h);
      const x = el('button', 'close', '×');
      x.type = 'button';
      x.setAttribute('aria-label', '关闭');
      head.appendChild(x);
      const body = el('form', 'modal-body ui-body');
      body.noValidate = true;
      if (message) {
        for (const para of String(message).split('\n\n')) body.appendChild(el('p', 'ui-msg', para));
      }
      const inputs = {};
      for (const f of fields) {
        const wrap = el('label', 'ui-field' + (f.type === 'checkbox' ? ' ui-check' : ''));
        let input;
        if (f.type === 'select') {
          input = el('select');
          for (const o of f.options || []) {
            const [v, label] = Array.isArray(o) ? o : [o, o];
            const opt = el('option', null, label);
            opt.value = v;
            input.appendChild(opt);
          }
          input.value = f.value ?? '';
        } else if (f.type === 'textarea') {
          input = el('textarea');
          input.rows = f.rows || 3;
          input.value = f.value ?? '';
        } else {
          input = el('input');
          input.type = f.type || 'text';
          if (f.type === 'checkbox') input.checked = !!f.value;
          else input.value = f.value ?? '';
        }
        input.name = f.name;
        if (f.placeholder) input.placeholder = f.placeholder;
        if (f.maxlength) input.maxLength = f.maxlength;
        if (f.min != null) input.min = f.min;
        if (f.max != null) input.max = f.max;
        if (f.mono) input.classList.add('mono');
        if (f.type === 'checkbox') {
          wrap.appendChild(input);
          wrap.appendChild(el('span', null, f.label));
        } else {
          wrap.appendChild(el('span', 'ui-label', f.label + (f.required ? ' *' : '')));
          wrap.appendChild(input);
        }
        if (f.help) wrap.appendChild(el('small', 'ui-help', f.help));
        body.appendChild(wrap);
        inputs[f.name] = { input, f };
      }
      const err = el('div', 'form-msg err');
      body.appendChild(err);
      const foot = el('div', 'modal-foot');
      const bCancel = el('button', 'btn', cancel);
      bCancel.type = 'button';
      const bOk = el('button', 'btn ' + (danger ? 'danger' : 'primary'), ok);
      bOk.type = 'submit';
      if (cancel !== null) foot.appendChild(bCancel);
      foot.appendChild(bOk);
      body.appendChild(foot);
      box.appendChild(head);
      box.appendChild(body);
      mask.appendChild(box);
      document.body.appendChild(mask);

      const finish = (v) => {
        open = null;
        window.removeEventListener('keydown', onKey, true);
        mask.remove();
        if (back && back.focus) back.focus();
        resolve(v);
      };
      const values = () => {
        const out = {};
        for (const [k, { input, f }] of Object.entries(inputs)) out[k] = f.type === 'checkbox' ? input.checked : input.value;
        return out;
      };
      const submit = (e) => {
        e?.preventDefault();
        for (const { input, f } of Object.values(inputs)) {
          if (f.required && f.type !== 'checkbox' && !String(input.value).trim()) {
            err.textContent = `请填写${f.label}`;
            input.focus();
            return;
          }
          const msg = f.validate?.(input.type === 'checkbox' ? input.checked : input.value);
          if (msg) { err.textContent = msg; input.focus(); return; }
        }
        finish(fields.length ? values() : true);
      };
      const onKey = (e) => {
        if (e.key === 'Escape') { e.preventDefault(); e.stopImmediatePropagation(); finish(null); return; }
        // 焦点留在对话框内
        if (e.key === 'Tab') {
          e.stopImmediatePropagation();
          const items = [...box.querySelectorAll('button, input, select, textarea')].filter((x) => !x.disabled);
          const first = items[0], last = items[items.length - 1];
          if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
          else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
      };
      body.addEventListener('submit', submit);
      bCancel.addEventListener('click', () => finish(null));
      x.addEventListener('click', () => finish(null));
      mask.addEventListener('mousedown', (e) => { if (e.target === mask && !fields.length) finish(null); });
      window.addEventListener('keydown', onKey, true);
      open = { cancel: () => finish(null) };
      const firstInput = Object.values(inputs)[0]?.input;
      (firstInput || (danger ? bCancel : bOk)).focus();
      if (firstInput && firstInput.select && firstInput.type !== 'checkbox') firstInput.select();
    });
  }

  // ---- 分页器：box 为容器，state = { page }（从 0 开始），total 为条数，size 为每页条数；翻页时调用 onPage
  function pager(box, state, total, size, onPage) {
    const pages = Math.max(1, Math.ceil(total / size));
    if (state.page >= pages) state.page = pages - 1;
    if (state.page < 0) state.page = 0;
    box.replaceChildren();
    if (pages <= 1) return { from: 0, to: total };
    const btn = (text, d, off) => {
      const b = el('button', 'btn sm', text);
      b.type = 'button';
      b.disabled = off;
      b.addEventListener('click', () => { state.page += d; onPage(); });
      return b;
    };
    box.append(el('span', 'muted', `共 ${total} 条`), btn('上一页', -1, state.page <= 0),
      el('span', 'muted', `${state.page + 1} / ${pages}`), btn('下一页', 1, state.page >= pages - 1));
    return { from: state.page * size, to: Math.min(total, (state.page + 1) * size) };
  }

  return {
    toast,
    pager,
    // 提示：需要用户读完的说明（如只显示一次的令牌）
    alert: (message, opt = {}) => dialog({ title: opt.title || '提示', message, cancel: null, ok: opt.ok || '知道了' }).then(() => {}),
    // 确认：返回 true / false。危险操作 danger: true，确认按钮写动作本身
    confirm: (message, opt = {}) => dialog({ title: opt.title || '请确认', message, ok: opt.ok || '确定', cancel: opt.cancel || '取消', danger: !!opt.danger }).then((v) => !!v),
    // 输入：返回字符串；取消返回 null。multiline 为多行输入，required 为必填
    prompt: (message, value = '', opt = {}) => dialog({
      title: opt.title || '请输入', message: opt.label ? message : '', ok: opt.ok || '确定', danger: !!opt.danger,
      fields: [{ name: 'v', label: opt.label || message, value, type: opt.multiline ? 'textarea' : (opt.type || 'text'), required: !!opt.required,
        maxlength: opt.maxlength || (opt.multiline ? 2000 : 500), placeholder: opt.placeholder, help: opt.help, min: opt.min }],
    }).then((v) => (v ? v.v : null)),
    // 表单：fields 为 [{name, label, type, value, options, required, help, validate}]，返回各字段的值；取消返回 null
    form: (opt) => dialog(opt),
  };
})();
