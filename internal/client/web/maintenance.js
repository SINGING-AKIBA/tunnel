// 清单只保留在当前本机页面，远端只能使用客户端签发的一次性任务编号。
window.createMaintenance = function (field, refresh) {
  'use strict';
  const allow = field('AllowMaintenance'), confirm = field('ConfirmMaintenance');
  const manager = field('Manager'), software = field('SoftwareID'), mapping = field('Mapping');
  const actions = { install: '安装', upgrade: '升级', check: '查版本', enable_mapping: '启用映射', disable_mapping: '停用映射' };
  const phases = { ready: '待提交', queued: '排队中', running: '执行中', succeeded: '成功', failed: '失败', skipped: '已跳过' };
  const entries = [];
  let options = {}, previous = '', progress = '';
  const message = (text, error = false) => {
    field('PlanHint').textContent = text;
    field('PlanHint').dataset.error = String(error);
  };
  function row(kind, name, detail) {
    const li = document.createElement('li'), title = document.createElement('div');
    title.textContent = actions[kind] + ' · ' + name;
    if (detail) {
      const hint = document.createElement('small');
      hint.textContent = detail;
      title.append(hint);
    }
    li.append(title);
    return li;
  }
  function drawPlan() {
    confirm.checked = false;
    confirm.disabled = entries.length === 0;
    field('PlanCount').textContent = options.maxTasks ? entries.length + ' / ' + options.maxTasks : '';
    message(entries.length ? '先处理软件，再切换映射。任一任务失败时，跳过同批后续任务。' : '请先加入至少一项任务。');
    field('Plan').replaceChildren(...entries.map(({ choice, label, detail }, i) => {
      const li = row(choice.kind, label, detail), remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'btn btn--secondary btn--sm';
      remove.textContent = '移除';
      remove.setAttribute('aria-label', '移除 ' + label);
      remove.onclick = () => { entries.splice(i, 1); drawPlan(); refresh(); };
      li.append(remove);
      return li;
    }));
  }
  function clear() {
    allow.checked = false;
    software.value = mapping.value = '';
    field('Editor').hidden = true;
    entries.length = 0;
    drawPlan();
  }
  function syncInputs() {
    const pm = options.managers?.find((m) => m.id === manager.value);
    const disabled = !pm || !!pm.unavailable;
    const action = field('SoftwareAction');
    for (const opt of action.options) opt.disabled = !!pm?.checkOnly && opt.value !== 'check';
    if (pm?.checkOnly) action.value = 'check';
    action.disabled = software.disabled = field('AddSoftware').disabled = disabled;
    software.placeholder = pm?.example || '软件包标识';
    const hint = pm?.checkOnly ? '当前账号只能查询版本，客户端不会自动提权。' :
      action.value === 'check' ? '仅返回指定软件的已安装版本。' : '使用本机已有的软件源和权限，可能同时安装依赖。';
    field('ManagerHint').textContent = pm?.unavailable || (pm
      ? '填写软件标识，例如 ' + pm.example + '。多个标识用逗号或换行分隔。' + hint : '当前系统没有可用的包管理器。');
    const picked = options.mappings?.find((m) => m.key === mapping.value);
    field('AddMapping').disabled = !picked;
    field('MappingHint').textContent = picked?.description ||
      '只显示已保存的本机独立映射。如需新增，请先在「分享服务 → 高级映射」中保存。';
  }
  function setOptions(next) {
    const version = JSON.stringify(next);
    if (previous === version) return;
    const changed = allow.checked;
    previous = version;
    options = next || {};
    clear();
    manager.replaceChildren(...(options.managers || []).map((m) => new Option(m.id, m.id)));
    mapping.replaceChildren(new Option(options.mappings?.length ? '选择映射' : '暂无可用映射', ''),
      ...(options.mappings || []).map((m) => new Option(actions[m.kind] + ' · ' + m.name, m.key)));
    mapping.disabled = !options.mappings?.length;
    syncInputs();
    if (changed && next) window.Aurora.toast('本机选项已变化，请重新核对运维清单', 'warning');
  }
  function add(batch) {
    const all = entries.concat(batch);
    if (all.length > options.maxTasks) return message('单次授权最多 ' + options.maxTasks + ' 项。', true);
    const keys = all.map(({ choice }) => (choice.manager || '') + '/' + choice.target.toLowerCase());
    if (new Set(keys).size !== all.length) {
      return message('有重复目标，请检查清单和本次输入。每个目标只能选择一项操作。', true);
    }
    entries.push(...batch);
    entries.sort((a, b) => Number(!!b.choice.manager) - Number(!!a.choice.manager));
    if (batch[0].choice.manager) software.value = '';
    else mapping.value = '';
    drawPlan();
    syncInputs();
    refresh();
  }
  function changed() { confirm.checked = false; syncInputs(); refresh(); }
  allow.onchange = () => { if (!allow.checked) clear(); refresh(); };
  confirm.onchange = refresh;
  manager.onchange = field('SoftwareAction').onchange = mapping.onchange = changed;
  software.oninput = changed;
  software.onkeydown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); field('AddSoftware').click(); }
  };
  field('AddSoftware').onclick = () => {
    const pm = options.managers.find((m) => m.id === manager.value);
    const pattern = new RegExp(pm.pattern);
    const targets = software.value.trim().split(/[,，\n]/).map((s) => s.trim());
    const bad = targets.findIndex((s) => s.length > 128 || s.includes('..') || !pattern.test(s));
    if (bad !== -1) return message('第 ' + (bad + 1) + ' 项标识无效，请填写准确的 ' + pm.id + ' 软件标识。', true);
    add(targets.map((target) => ({
      choice: { kind: field('SoftwareAction').value, manager: pm.id, target }, label: target, detail: pm.id,
    })));
  };
  field('AddMapping').onclick = () => {
    const item = options.mappings?.find((m) => m.key === mapping.value);
    if (item) add([{ choice: { kind: item.kind, target: item.key }, label: item.name, detail: item.description }]);
  };
  function drawProgress(tasks) {
    const version = JSON.stringify(tasks);
    if (version === progress) return;
    progress = version;
    field('Progress').hidden = !tasks.length;
    const finished = tasks.filter((t) => ['succeeded', 'failed', 'skipped'].includes(t.state)).length;
    field('ProgressCount').textContent = '已结束 ' + finished + ' / ' + tasks.length;
    field('Jobs').replaceChildren(...tasks.map((t) => {
      const li = row(t.kind, t.target, t.detail), state = document.createElement('span');
      state.dataset.state = t.state;
      state.textContent = phases[t.state] || '未知';
      li.append(state);
      return li;
    }));
  }
  const valid = () => !allow.checked ||
    (entries.length > 0 && confirm.checked && !software.value.trim() && !mapping.value);
  function render(state, available, busy) {
    setOptions(state.maintenanceOptions);
    field('Maintenance').hidden = !available || !state.maintenanceOptions;
    if (field('Maintenance').hidden && allow.checked) clear();
    field('Editor').hidden = !allow.checked;
    field('Editor').disabled = allow.disabled = busy;
    drawProgress(state.maintenance || []);
    return valid();
  }
  function payload() {
    if (!allow.checked) return {};
    return { allowMaintenance: true, confirmMaintenance: confirm.checked, tasks: entries.map((e) => e.choice) };
  }
  return { clear, valid, render, payload };
};
