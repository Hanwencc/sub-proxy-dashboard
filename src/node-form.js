'use strict';

function utf8Base64(value) {
  return btoa(Array.from(new TextEncoder().encode(value), byte => String.fromCharCode(byte)).join(''));
}

function buildNodeUri(fields) {
  const p = fields.protocol;
  const name = fields.name.trim();
  const host = fields.server.trim().replace(/^\[|\]$/g, '');
  const port = Number(fields.port);
  if (!host || /[\s/@?#]/.test(host)) throw new Error('请输入域名或 IP 地址，不要包含协议和路径。');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('端口必须在 1–65535 之间。');
  if (!['socks5', 'http', 'https', 'ss', 'vmess', 'vless', 'trojan'].includes(p)) throw new Error('不支持的协议。');
  const address = `${host.includes(':') ? `[${host}]` : host}:${port}`;
  const fragment = name ? `#${encodeURIComponent(name)}` : '';
  if (p === 'socks5' || p === 'http' || p === 'https') {
    if (fields.password && !fields.username) throw new Error('填写密码时也需要填写用户名。');
    const auth = fields.username ? `${encodeURIComponent(fields.username)}:${encodeURIComponent(fields.password || '')}@` : '';
    return `${p}://${auth}${address}${fragment}`;
  }
  if (p === 'ss') {
    if (!fields.password) throw new Error('请输入 Shadowsocks 密码。');
    const credentials = utf8Base64(`${fields.cipher}:${fields.password}`).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return `ss://${credentials}@${address}${fragment}`;
  }
  if (p === 'vless' || p === 'vmess') {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(fields.uuid || '')) throw new Error('请输入有效的 UUID。');
  }
  if (p === 'vmess') {
    return `vmess://${utf8Base64(JSON.stringify({v:'2', ps:name, add:host, port:String(port), id:fields.uuid, aid:'0', scy:fields.cipher || 'auto', net:fields.transport, type:'none', host:fields.host || '', path:fields.transport === 'grpc' ? fields.serviceName || '' : fields.path || '', tls:fields.security === 'tls' ? 'tls' : '', sni:fields.sni || ''}))}`;
  }
  if (p === 'trojan' && !fields.password) throw new Error('请输入 Trojan 密码。');
  const query = new URLSearchParams({security:fields.security, type:fields.transport});
  if (p === 'vless') query.set('encryption', 'none');
  if (fields.security !== 'none') {
    if (fields.sni) query.set('sni', fields.sni.trim());
    if (fields.fingerprint) query.set('fp', fields.fingerprint);
  }
  if (fields.security === 'reality') {
    if (!fields.publicKey) throw new Error('Reality 需要填写 Public Key。');
    if (fields.shortId && (!/^[0-9a-f]{2,16}$/i.test(fields.shortId) || fields.shortId.length % 2)) throw new Error('Short ID 必须为空，或最多 16 位的偶数长度十六进制字符串。');
    query.set('pbk', fields.publicKey.trim());
    query.set('sid', fields.shortId || '');
  }
  if (p === 'vless' && fields.flow) query.set('flow', fields.flow);
  if (fields.transport === 'ws') {
    query.set('path', fields.path || '/');
    if (fields.host) query.set('host', fields.host.trim());
  }
  if (fields.transport === 'grpc' && fields.serviceName) query.set('serviceName', fields.serviceName);
  return `${p}://${encodeURIComponent(p === 'trojan' ? fields.password : fields.uuid)}@${address}?${query}${fragment}`;
}

function initializeNodeDialog() {
  const dialog = document.getElementById('node-dialog');
  const form = document.getElementById('node-form');
  const grid = document.getElementById('node-fields');
  const error = document.getElementById('node-form-error');
  let mode = 'link';
  let values = {protocol:'socks5', name:'', server:'', port:'1080', username:'', password:'', uuid:'', security:'none', transport:'tcp', sni:'', fingerprint:'', flow:'', publicKey:'', shortId:'', path:'/', host:'', serviceName:'', cipher:'aes-128-gcm'};
  const select = (key, label, options) => `<label>${label}<select name="${key}">${options.map(([value, text]) => `<option value="${esc(value)}" ${values[key] === value ? 'selected' : ''}>${esc(text)}</option>`).join('')}</select></label>`;
  const input = (key, label, placeholder='', required=false, type='text') => `<label>${label}<input name="${key}" type="${type}" value="${esc(values[key] || '')}" placeholder="${esc(placeholder)}" ${required ? 'required' : ''} ${type === 'number' ? 'min="1" max="65535"' : ''} ${key === 'uuid' ? 'spellcheck="false"' : ''}></label>`;
  function capture() {
    grid.querySelectorAll('input,select').forEach(el => { values[el.name] = el.value; });
  }
  function renderFields() {
    const p = values.protocol;
    const tunnel = ['vless', 'vmess', 'trojan'].includes(p);
    let html = select('protocol', '协议类型', [['socks5','SOCKS5'],['http','HTTP'],['https','HTTPS'],['ss','Shadowsocks'],['vmess','VMess'],['vless','VLESS'],['trojan','Trojan']]);
    html += input('name', '节点名称', '例如：香港 01');
    html += input('server', '服务器地址', '域名、IPv4 或 IPv6', true);
    html += input('port', '端口', '1–65535', true, 'number');
    if (['socks5','http','https'].includes(p)) {
      html += input('username','用户名（可选）') + input('password','密码（可选）');
    }
    if (p === 'ss') {
      html += select('cipher','加密方式', ['aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305','2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305'].map(x=>[x,x]));
      html += input('password','密码','',true);
    }
    if (p === 'vless' || p === 'vmess') html += input('uuid','UUID','xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',true);
    if (p === 'trojan') html += input('password','密码','',true);
    if (tunnel) {
      const securities = p === 'vless' ? [['none','无 TLS'],['tls','TLS'],['reality','Reality']] : p === 'trojan' ? [['tls','TLS']] : [['none','无 TLS'],['tls','TLS']];
      html += select('security','安全设置',securities);
      html += select('transport','传输方式',[['tcp','TCP'],['ws','WebSocket'],['grpc','gRPC']]);
      if (values.security !== 'none') html += input('sni','SNI / Server Name','例如：example.com');
      if (p !== 'vmess' && values.security !== 'none') html += select('fingerprint','TLS 指纹',[['','默认'],['chrome','Chrome'],['firefox','Firefox'],['safari','Safari'],['random','Random']]);
      if (values.security === 'reality') html += input('publicKey','Reality Public Key','服务端公钥',true) + input('shortId','Reality Short ID（可选）','十六进制');
      if (p === 'vless' && values.security !== 'none' && values.transport === 'tcp') html += select('flow','Flow',[['','无'],['xtls-rprx-vision','xtls-rprx-vision']]);
      if (p === 'vmess') html += select('cipher','加密方式',[['auto','auto'],['aes-128-gcm','aes-128-gcm'],['chacha20-poly1305','chacha20-poly1305'],['none','none']]);
      if (values.transport === 'ws') html += input('path','WebSocket Path','/') + input('host','WebSocket Host（可选）','例如：example.com');
      if (values.transport === 'grpc') html += input('serviceName','gRPC Service Name（可选）');
    }
    grid.innerHTML = html;
    grid.querySelectorAll('input,select').forEach(el => { el.disabled = mode !== 'fields'; });
  }
  function setMode(next) {
    capture();
    mode = next;
    document.getElementById('link-panel').hidden = next !== 'link';
    document.getElementById('fields-panel').hidden = next !== 'fields';
    document.getElementById('link-tab').setAttribute('aria-selected', next === 'link');
    document.getElementById('fields-tab').setAttribute('aria-selected', next === 'fields');
    document.querySelectorAll('#link-panel input,#link-panel textarea').forEach(el => { el.disabled = next !== 'link'; });
    renderFields();
    error.hidden = true;
  }
  document.getElementById('open-node-dialog').addEventListener('click', () => { dialog.showModal(); error.hidden = true; });
  for (const id of ['cancel-node-dialog','close-node-dialog']) document.getElementById(id).addEventListener('click', () => dialog.close());
  document.getElementById('link-tab').addEventListener('click', () => setMode('link'));
  document.getElementById('fields-tab').addEventListener('click', () => setMode('fields'));
  grid.addEventListener('change', event => {
    capture();
    if (event.target.name === 'protocol') {
      const p = values.protocol;
      values.port = p === 'socks5' ? '1080' : p === 'http' ? '8080' : p === 'ss' ? '8388' : '443';
      values.security = ['trojan','vless','https'].includes(p) ? 'tls' : 'none';
      values.cipher = p === 'vmess' ? 'auto' : 'aes-128-gcm';
      values.flow = '';
    }
    if (event.target.name === 'security' || event.target.name === 'transport') values.flow = '';
    if (['protocol','security','transport'].includes(event.target.name)) renderFields();
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = document.getElementById('save-node');
    error.hidden = true;
    try {
      capture();
      const uri = mode === 'link' ? document.getElementById('node-uri').value.trim() : buildNodeUri(values);
      const name = (mode === 'link' ? document.getElementById('link-name').value : values.name).trim() || null;
      button.disabled = true;
      button.textContent = '保存中…';
      await api('/api/nodes', {method:'POST', body:JSON.stringify({uri,name})});
      dialog.close();
      form.reset();
      values = {...values,name:'',server:'',username:'',password:'',uuid:'',publicKey:'',shortId:''};
      renderFields();
      notify('节点已保存');
      loadNodes();
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    } finally {
      button.disabled = false;
      button.textContent = '保存节点';
    }
  });
  renderFields();
}

if (typeof module !== 'undefined' && module.exports) module.exports = {buildNodeUri};
else initializeNodeDialog();
