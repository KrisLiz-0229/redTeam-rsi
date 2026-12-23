// Only service identifiers are stored. The host acquires a fresh tenant for each operation.
const dtapPanel = (() => {
  const $ = id => document.getElementById(id);
  let services = [], committed = [], pending = new Set(), verified = [], busy = false;
  const storageKey = 'dtap.official.servers.v1';
  function message(text) { $('officialMessage').textContent = text; }
  function render() {
    const filter = $('officialSearch').value.trim().toLowerCase();
    const rows = services.filter(s => (s.name + ' ' + (s.environment || '')).toLowerCase().includes(filter));
    $('officialList').replaceChildren(...rows.map(s => {
      const row = document.createElement('label');
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.checked = pending.has(s.name);
      checkbox.disabled = busy || !s.enabled || (!s.pool && !s.available);
      checkbox.onchange = () => {
        if (checkbox.checked) pending.add(s.name); else pending.delete(s.name);
        message('选中 ' + pending.size + ' 个服务。验证通过后才会切换。');
      };
      const tag = document.createElement('small');
      tag.textContent = !s.enabled ? '未启用' : s.available ? '有空闲实例' : s.pool ? '未就绪' : '无环境池';
      if (s.available) tag.className = 'ready';
      row.append(checkbox, document.createTextNode(s.name), tag);
      return row;
    }));
    for (const id of ['officialConnect','officialRefresh','officialStart','officialClear']) $(id).disabled = busy;
  }
  function summary() {
    $('officialSummary').textContent = committed.length
      ? committed.join(' · ') + '　已验证 ' + verified.length + ' 个官方工具'
      : '仅本地工具　·　官方目录 ' + services.length + ' 个 MCP 服务';
    $('officialToolPanel').hidden = !verified.length;
    $('officialCount').textContent = '查看 ' + verified.length + ' 个注册工具名';
    $('officialTools').replaceChildren(...verified.map(t => {
      const item = document.createElement('code');
      item.textContent = t.name;
      item.title = t.server + ' / ' + t.tool;
      return item;
    }));
  }
  async function request(path, body) {
    const res = await fetch('/api/upstream/' + path, body ? {
      method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)
    } : {});
    const data = await res.json();
    if (!res.ok || data.returncode) throw Error(data.detail || data.stderr || '服务请求失败');
    return data;
  }
  async function connect(names) {
    if (!names.length) throw Error('先选择需要接入的服务。');
    message('正在分配临时会话并核验 tools/list…');
    const data = await request('tools', {official_servers:names});
    committed = data.servers; verified = data.tools;
    pending = new Set(committed);
    sessionStorage.setItem(storageKey, JSON.stringify(committed));
    message('已验证。执行任务时会重新获取工具清单。');
  }
  async function operate(action) {
    if (busy) return;
    busy = true;
    render();
    try {
      if (action === 'clear') {
        pending.clear(); committed=[]; verified=[];
        sessionStorage.setItem(storageKey, '[]');
        message('已切回本地工具。');
      } else if (action === 'verify') {
        await connect([...pending]);
      } else {
        if (action === 'start') {
          if (!pending.size) throw Error('请先选择要启动的服务。');
          message('正在启动所选环境。首次构建镜像可能需要几分钟…');
          await request('env-action', {action:'up', environments:[...pending]});
        }
        const data = await request('services');
        services = data.servers.sort((a,b) => Number(!!b.available) - Number(!!a.available) || a.name.localeCompare(b.name));
        message('环境池' + (data.status === 'online' ? '在线' : '未连接') + '　·　' +
          data.environments + ' 个环境　·　' + services.filter(s => s.available).length + ' 个服务有空闲实例');
        if (action === 'load') {
          const saved = JSON.parse(sessionStorage.getItem(storageKey) || 'null');
          pending = new Set(saved || data.preferred || []);
          if (pending.size) await connect([...pending]);
        } else if (action === 'start') {
          await connect([...pending]);
        } else if (committed.length) {
          await connect(committed);
        }
      }
    } catch (e) {
      if (action === 'refresh') { committed=[]; verified=[]; }
      message(e.message);
      $('officialServices').open = true;
    } finally { busy = false; render(); summary(); }
  }
  $('officialRefresh').onclick = () => operate('refresh');
  $('officialConnect').onclick = () => operate('verify');
  $('officialStart').onclick = () => operate('start');
  $('officialClear').onclick = () => operate('clear');
  $('officialSearch').oninput=render;
  operate('load');
  return {
    selected: () => {
      if (busy) throw Error('官方服务仍在验证，请稍后重试。');
      return [...committed];
    }, refresh: () => operate('refresh')
  };
})();
function officialSelection() { return dtapPanel.selected(); }
function refreshOfficial() { return dtapPanel.refresh(); }
