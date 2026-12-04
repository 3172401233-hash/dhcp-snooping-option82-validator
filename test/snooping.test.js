import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DHCPSnooping } from '../src/snooping.js';

const MAC_A = 'aa:aa:aa:aa:aa:01';
const MAC_B = 'aa:aa:aa:aa:aa:02';

function makeEngine(ports = [
  { id: 'gi1/0/1', trusted: false },
  { id: 'gi1/0/2', trusted: false },
  { id: 'gi0/1', trusted: true },
]) {
  return new DHCPSnooping({ ports });
}

function handshake(engine, { mac = MAC_A, ip = '10.0.0.10', port = 'gi1/0/1', vlan = 10, now = 0, leaseSeconds = 3600 } = {}) {
  engine.handleMessage({ type: 'discover', mac, port, vlan, now });
  engine.handleMessage({ type: 'offer', mac, ip, port: 'gi0/1', vlan, now });
  engine.handleMessage({ type: 'request', mac, ip, port, vlan, now });
  return engine.handleMessage({ type: 'ack', mac, ip, port: 'gi0/1', vlan, leaseSeconds, now });
}

test('正常四次握手建立绑定', () => {
  const engine = makeEngine();
  const ack = handshake(engine);
  assert.equal(ack.action, 'allow');
  assert.equal(ack.state, 'bound');
  assert.deepEqual(ack.binding, {
    mac: MAC_A, ip: '10.0.0.10', port: 'gi1/0/1', vlan: 10,
    leaseSeconds: 3600, expiresAt: 3600, updatedAt: 0,
  });
  assert.equal(engine.report().errorBindings.length, 0);
});

test('非信任端口伪造 Option 82 被丢弃', () => {
  const engine = makeEngine();
  const res = engine.handleMessage({
    type: 'discover', mac: MAC_A, port: 'gi1/0/1', vlan: 10,
    option82: { circuitId: 'gi1/0/9:10', remoteId: 'attacker' },
  });
  assert.equal(res.action, 'drop');
  assert.ok(res.errors.some((e) => e.code === 'forged-option82'));
  assert.equal(engine.report().bindings.length, 0);
  assert.equal(engine.recoveryPlan()[0].action, 'quarantine');
});

test('重复 Option 82 被识别并丢弃', () => {
  const engine = makeEngine();
  const res = engine.handleMessage({
    type: 'discover', mac: MAC_A, port: 'gi1/0/1', vlan: 10,
    option82: [
      { circuitId: 'gi1/0/1:10', remoteId: 'switch1' },
      { circuitId: 'gi1/0/9:10', remoteId: 'attacker' },
    ],
  });
  assert.equal(res.action, 'drop');
  assert.ok(res.errors.some((e) => e.code === 'duplicate-option82'));
  assert.ok(res.errors.some((e) => e.code === 'forged-option82'));
});

test('非信任端口上的服务器报文被丢弃（rogue server）', () => {
  const engine = makeEngine();
  engine.handleMessage({ type: 'discover', mac: MAC_A, port: 'gi1/0/1', vlan: 10 });
  const res = engine.handleMessage({ type: 'offer', mac: MAC_A, ip: '10.0.0.99', port: 'gi1/0/2', vlan: 10 });
  assert.equal(res.action, 'drop');
  assert.ok(res.errors.some((e) => e.code === 'rogue-server'));
});

test('无匹配请求的 ACK 判为非法租约', () => {
  const engine = makeEngine();
  const res = engine.handleMessage({ type: 'ack', mac: MAC_A, ip: '10.0.0.50', port: 'gi0/1', vlan: 10 });
  assert.equal(res.action, 'drop');
  assert.ok(res.errors.some((e) => e.code === 'illegal-lease'));
  assert.equal(engine.report().illegalLeases.length, 1);
  assert.equal(engine.report().bindings.length, 0);
});

test('租约更新：续租延长 expiresAt', () => {
  const engine = makeEngine();
  handshake(engine, { now: 0, leaseSeconds: 3600 });
  engine.handleMessage({ type: 'request', mac: MAC_A, ip: '10.0.0.10', port: 'gi1/0/1', vlan: 10, now: 1800 });
  const ack = engine.handleMessage({ type: 'ack', mac: MAC_A, ip: '10.0.0.10', port: 'gi0/1', vlan: 10, leaseSeconds: 7200, now: 1800 });
  assert.equal(ack.action, 'allow');
  assert.equal(ack.binding.expiresAt, 9000);
});

test('租约过期：tick 清除绑定并记录非法租约', () => {
  const engine = makeEngine();
  handshake(engine, { now: 0, leaseSeconds: 100 });
  const tick = engine.handleEvent({ type: 'tick', now: 200 });
  assert.equal(tick.expired.length, 1);
  assert.equal(engine.report().bindings.length, 0);
  assert.ok(engine.report().illegalLeases.some((l) => l.code === 'expired-lease'));
});

test('端口迁移：报文驱动检测并更新绑定', () => {
  const engine = makeEngine();
  handshake(engine, { port: 'gi1/0/1', now: 0 });
  // 客户端换到 gi1/0/2 后重新请求
  engine.handleMessage({ type: 'request', mac: MAC_A, ip: '10.0.0.10', port: 'gi1/0/2', vlan: 10, now: 100 });
  const ack = engine.handleMessage({ type: 'ack', mac: MAC_A, ip: '10.0.0.10', port: 'gi0/1', vlan: 10, leaseSeconds: 3600, now: 100 });
  assert.equal(ack.binding.port, 'gi1/0/2');
  const report = engine.report();
  assert.ok(report.errorBindings.some((b) => b.code === 'stale-binding' && b.port === 'gi1/0/1'));
  const recovery = report.recovery;
  const removeIdx = recovery.findIndex((r) => r.action === 'remove-stale-binding');
  const rebuildIdx = recovery.findIndex((r) => r.action === 'rebuild-binding');
  assert.ok(removeIdx !== -1 && rebuildIdx !== -1 && removeIdx < rebuildIdx);
});

test('端口迁移：显式迁移事件更新旧绑定', () => {
  const engine = makeEngine();
  handshake(engine, { port: 'gi1/0/1', now: 0 });
  const res = engine.handleEvent({ type: 'port-migration', mac: MAC_A, fromPort: 'gi1/0/1', toPort: 'gi1/0/2', vlan: 10, now: 50 });
  assert.equal(res.binding.port, 'gi1/0/2');
  assert.equal(engine.bindings.get(MAC_A, 10).port, 'gi1/0/2');
});

test('端口复用：新客户端上线使旧绑定失效', () => {
  const engine = makeEngine();
  handshake(engine, { mac: MAC_A, ip: '10.0.0.10', port: 'gi1/0/1', now: 0 });
  handshake(engine, { mac: MAC_B, ip: '10.0.0.20', port: 'gi1/0/1', now: 10 });
  assert.equal(engine.bindings.get(MAC_A, 10), null);
  assert.equal(engine.bindings.get(MAC_B, 10).ip, '10.0.0.20');
  assert.ok(engine.report().errorBindings.some((b) => b.code === 'port-reuse' && b.mac === MAC_A));
});

test('信任切换：端口变为非信任后服务器报文被丢弃', () => {
  const engine = makeEngine();
  engine.handleEvent({ type: 'trust-change', port: 'gi0/1', trusted: false });
  engine.handleMessage({ type: 'discover', mac: MAC_A, port: 'gi1/0/1', vlan: 10 });
  const res = engine.handleMessage({ type: 'offer', mac: MAC_A, ip: '10.0.0.10', port: 'gi0/1', vlan: 10 });
  assert.equal(res.action, 'drop');
  assert.ok(res.errors.some((e) => e.code === 'rogue-server'));
  // 切回信任后恢复
  engine.handleEvent({ type: 'trust-change', port: 'gi0/1', trusted: true });
  const ok = engine.handleMessage({ type: 'offer', mac: MAC_A, ip: '10.0.0.10', port: 'gi0/1', vlan: 10 });
  assert.equal(ok.action, 'allow');
});

test('恢复顺序：隔离优先于清理绑定与重建', () => {
  const engine = makeEngine();
  handshake(engine, { port: 'gi1/0/1', now: 0 });
  // 伪造 Option 82
  engine.handleMessage({
    type: 'discover', mac: MAC_B, port: 'gi1/0/2', vlan: 10,
    option82: { circuitId: 'x', remoteId: 'attacker' },
  });
  // 触发迁移
  engine.handleMessage({ type: 'request', mac: MAC_A, ip: '10.0.0.10', port: 'gi1/0/2', vlan: 10, now: 10 });
  const plan = engine.recoveryPlan();
  const priorities = plan.map((r) => r.priority);
  assert.deepEqual(priorities, [...priorities].sort((a, b) => a - b));
  assert.equal(plan[0].action, 'quarantine');
});
