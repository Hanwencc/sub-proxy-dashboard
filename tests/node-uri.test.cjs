const {test} = require('node:test');
const assert = require('node:assert/strict');
const {buildNodeUri} = require('../src/node-form.js');

const defaults = {protocol:'socks5', name:'Test', server:'example.test', port:'1080', username:'', password:'', uuid:'00000000-0000-0000-0000-000000000001', security:'tls', transport:'tcp', cipher:'aes-128-gcm'};

test('SOCKS5 escapes credentials and brackets IPv6', () => {
  const uri = buildNodeUri({...defaults, server:'2001:db8::1', username:'a@b', password:'p:/?#', name:'香港节点'});
  const parsed = new URL(uri);
  assert.equal(parsed.hostname, '[2001:db8::1]');
  assert.equal(decodeURIComponent(parsed.username), 'a@b');
  assert.equal(decodeURIComponent(parsed.password), 'p:/?#');
  assert.equal(decodeURIComponent(parsed.hash.slice(1)), '香港节点');
});

test('Shadowsocks preserves unicode passwords in URL-safe base64', () => {
  const uri = buildNodeUri({...defaults, protocol:'ss', password:'密码@:/'});
  const encoded = uri.slice(5, uri.indexOf('@'));
  assert.match(encoded, /^[A-Za-z0-9_-]+$/);
  assert.equal(Buffer.from(encoded, 'base64url').toString(), 'aes-128-gcm:密码@:/');
});

test('VMess gRPC stores service name and TLS in its share document', () => {
  const uri = buildNodeUri({...defaults, protocol:'vmess', name:'测试', transport:'grpc', serviceName:'proxy', sni:'tls.example.test', cipher:'auto'});
  const parsed = JSON.parse(Buffer.from(uri.slice(8), 'base64').toString());
  assert.equal(parsed.ps, '测试');
  assert.equal(parsed.path, 'proxy');
  assert.equal(parsed.net, 'grpc');
  assert.equal(parsed.tls, 'tls');
});

test('VLESS Reality includes key, short ID and fingerprint', () => {
  const uri = buildNodeUri({...defaults, protocol:'vless', security:'reality', publicKey:'key', shortId:'abcd', fingerprint:'chrome', flow:'xtls-rprx-vision'});
  const query = new URL(uri).searchParams;
  assert.equal(query.get('pbk'), 'key');
  assert.equal(query.get('sid'), 'abcd');
  assert.equal(query.get('flow'), 'xtls-rprx-vision');
  assert.equal(query.get('fp'), 'chrome');
});

test('Trojan puts password before @ and preserves WebSocket parameters', () => {
  const uri = buildNodeUri({...defaults, protocol:'trojan', password:'p@ss', transport:'ws', path:'/ws?x=1', host:'ws.example.test'});
  const parsed = new URL(uri);
  assert.equal(decodeURIComponent(parsed.username), 'p@ss');
  assert.equal(parsed.searchParams.get('path'), '/ws?x=1');
  assert.equal(parsed.searchParams.get('host'), 'ws.example.test');
});

test('invalid port, missing credentials and invalid Reality values are rejected', () => {
  assert.throws(() => buildNodeUri({...defaults, port:'65536'}));
  assert.throws(() => buildNodeUri({...defaults, protocol:'trojan'}));
  assert.throws(() => buildNodeUri({...defaults, protocol:'vless', security:'reality'}));
  assert.throws(() => buildNodeUri({...defaults, protocol:'vless', security:'reality', publicKey:'key', shortId:'abc'}));
});
