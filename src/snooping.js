// DHCP snooping 主引擎。
// 输入：DHCP 报文（含 Option 82、MAC/IP、端口、VLAN）、端口信任状态、
//      租约参数与迁移/信任切换/tick 事件。
// 输出：每个请求的允许动作、绑定结果，以及全局的错误绑定、非法租约与恢复顺序。

import { normalizeOption82, validateOption82 } from './option82.js';
import { BindingTable } from './binding-table.js';
import { ClientStateMachine } from './state-machine.js';

const SERVER_MESSAGES = new Set(['offer', 'ack', 'nak']);
const CLIENT_MESSAGES = new Set(['discover', 'request', 'release', 'decline', 'inform']);

// 恢复动作优先级（数值越小越先执行）
const RECOVERY_PRIORITY = {
  quarantine: 1, // 隔离伪造源/非法服务器端口
  'remove-stale-binding': 2, // 删除过期/错误绑定
  'clear-illegal-lease': 3, // 清理非法租约
  'rebuild-binding': 4, // 在正确端口重建绑定
  'audit-trust-config': 5, // 审计信任端口配置
};

export class DHCPSnooping {
  constructor({ ports = [] } = {}) {
    this.ports = new Map(); // portId -> { id, trusted }
    for (const port of ports) this.ports.set(port.id, { trusted: !!port.trusted });
    this.bindings = new BindingTable();
    this.clients = new Map(); // mac@vlan -> ClientStateMachine
    this.pending = new Map(); // mac@vlan -> { ip, port, vlan, offeredIp }
    this.errorBindings = []; // 错误绑定
    this.illegalLeases = []; // 非法租约
    this.recovery = []; // 恢复步骤（含优先级）
  }

  #port(id) {
    if (!this.ports.has(id)) this.ports.set(id, { trusted: false }); // 默认非信任
    return this.ports.get(id);
  }

  #client(mac, vlan) {
    const key = BindingTable.key(mac, vlan);
    if (!this.clients.has(key)) this.clients.set(key, new ClientStateMachine(mac, vlan));
    return this.clients.get(key);
  }

  #addRecovery(action, detail) {
    this.recovery.push({ action, priority: RECOVERY_PRIORITY[action] ?? 99, ...detail });
  }

  // 处理一条 DHCP 报文，返回 { action, state, binding, errors }
  handleMessage(msg) {
    const {
      type,
      mac,
      ip = null,
      port,
      vlan,
      leaseSeconds = 3600,
      now = 0,
    } = msg;
    const errors = [];
    const portState = this.#port(port);
    const option82 = normalizeOption82(msg.option82);
    const result = { action: 'allow', state: null, binding: null, errors };

    errors.push(...validateOption82(option82, { port, vlan }));

    if (!portState.trusted) {
      // 非信任端口：不允许出现服务器报文（防伪造 DHCP 服务器）
      if (SERVER_MESSAGES.has(type)) {
        errors.push({
          code: 'rogue-server',
          message: `非信任端口 ${port} 收到服务器报文 ${type}`,
          port,
          vlan,
        });
        this.#addRecovery('quarantine', { port, vlan, reason: 'rogue-server' });
        result.action = 'drop';
        return result;
      }
      // 非信任端口：客户端不得携带 Option 82（伪造 Option 82）
      if (option82.length > 0) {
        errors.push({
          code: 'forged-option82',
          message: `非信任端口 ${port} 上的客户端伪造 Option 82`,
          port,
          vlan,
          mac,
        });
        this.#addRecovery('quarantine', { port, vlan, mac, reason: 'forged-option82' });
        result.action = 'drop';
        return result;
      }
    }

    if (SERVER_MESSAGES.has(type)) {
      return this.#handleServerMessage(msg, result, errors);
    }
    if (CLIENT_MESSAGES.has(type)) {
      return this.#handleClientMessage(msg, result, errors, { leaseSeconds, now });
    }
    errors.push({ code: 'unknown-message', message: `未知报文类型 ${type}` });
    result.action = 'drop';
    return result;
  }

  #handleClientMessage(msg, result, errors, { leaseSeconds, now }) {
    const { type, mac, ip, port, vlan } = msg;
    const sm = this.#client(mac, vlan);
    const transition = sm.transition(type);
    if (!transition.ok) errors.push(transition.error);
    result.state = sm.state;

    const key = BindingTable.key(mac, vlan);
    if (type === 'discover') {
      this.pending.set(key, { port, vlan, offeredIp: null });
    } else if (type === 'request') {
      const pending = this.pending.get(key) ?? {};
      this.pending.set(key, { ...pending, ip, port, vlan });
      // 端口迁移检测：已绑定客户端从其他端口发起请求
      const binding = this.bindings.get(mac, vlan);
      if (binding && binding.port !== port) {
        this.#migrateBinding(binding, port, now, errors);
        result.binding = this.bindings.get(mac, vlan);
      }
    } else if (type === 'release') {
      this.bindings.remove(mac, vlan);
      this.pending.delete(key);
    } else if (type === 'decline') {
      const binding = this.bindings.get(mac, vlan);
      if (binding) {
        this.illegalLeases.push({
          code: 'declined-lease',
          message: `客户端 DECLINE 租约 ${binding.ip}，地址可能冲突`,
          ...binding,
        });
        this.#addRecovery('clear-illegal-lease', { mac, vlan, ip: binding.ip });
        this.bindings.remove(mac, vlan);
      }
      this.pending.delete(key);
    }
    return result;
  }

  #handleServerMessage(msg, result, errors) {
    const { type, mac, ip, port, vlan, leaseSeconds = 3600, now = 0 } = msg;
    const key = BindingTable.key(mac, vlan);
    const sm = this.#client(mac, vlan);

    if (type === 'offer') {
      const pending = this.pending.get(key) ?? {};
      this.pending.set(key, { ...pending, offeredIp: ip, serverPort: port });
      return result;
    }

    if (type === 'nak') {
      sm.transition('nak');
      this.pending.delete(key);
      result.state = sm.state;
      return result;
    }

    // ack：校验是否有匹配的未决请求
    const pending = this.pending.get(key);
    if (!pending || pending.ip !== ip) {
      const illegal = {
        code: 'illegal-lease',
        message: `ACK 与未决请求不匹配（mac=${mac} ip=${ip}），疑似伪造租约`,
        mac,
        ip,
        port,
        vlan,
      };
      errors.push(illegal);
      this.illegalLeases.push(illegal);
      this.#addRecovery('clear-illegal-lease', { mac, vlan, ip });
      result.action = 'drop';
      return result;
    }

    const transition = sm.transition('ack');
    if (!transition.ok) errors.push(transition.error);
    result.state = sm.state;

    // 端口复用：同一端口+VLAN 上的旧绑定属于其他客户端时清除
    for (const old of this.bindings.findByPort(pending.port, vlan)) {
      if (old.mac !== mac) {
        this.bindings.remove(old.mac, old.vlan);
        this.errorBindings.push({ code: 'port-reuse', message: `端口 ${pending.port} 被复用，旧绑定失效`, ...old });
        this.#addRecovery('remove-stale-binding', { mac: old.mac, vlan: old.vlan, port: old.port });
        this.#client(old.mac, old.vlan).force('expired');
      }
    }

    // 端口迁移：绑定端口与本次请求端口不一致时更新
    const existing = this.bindings.get(mac, vlan);
    if (existing && existing.port !== pending.port) {
      this.#migrateBinding(existing, pending.port, now, errors);
    }

    const binding = this.bindings.upsert({
      mac,
      ip,
      port: pending.port,
      vlan,
      leaseSeconds,
      expiresAt: now + leaseSeconds,
      updatedAt: now,
    });
    this.pending.delete(key);
    result.binding = binding;
    return result;
  }

  #migrateBinding(binding, newPort, now, errors) {
    const stale = { ...binding };
    this.errorBindings.push({
      code: 'stale-binding',
      message: `客户端 ${binding.mac} 迁移到 ${newPort}，旧端口 ${binding.port} 绑定失效`,
      ...stale,
    });
    errors.push({
      code: 'port-migration',
      message: `检测到端口迁移 ${binding.port} -> ${newPort}`,
      mac: binding.mac,
      vlan: binding.vlan,
    });
    this.#addRecovery('remove-stale-binding', { mac: binding.mac, vlan: binding.vlan, port: binding.port });
    this.#addRecovery('rebuild-binding', { mac: binding.mac, vlan: binding.vlan, port: newPort });
    this.bindings.upsert({ ...binding, port: newPort, updatedAt: now });
  }

  // 处理事件：port-migration / trust-change / tick
  handleEvent(event) {
    const errors = [];
    if (event.type === 'port-migration') {
      const { mac, fromPort, toPort, vlan, now = 0 } = event;
      const binding = this.bindings.get(mac, vlan);
      if (!binding) {
        errors.push({ code: 'migration-without-binding', message: `${mac} 无绑定，无法迁移`, mac, vlan });
      } else if (binding.port !== fromPort) {
        this.errorBindings.push({
          code: 'stale-binding',
          message: `绑定端口 ${binding.port} 与迁移源端口 ${fromPort} 不一致`,
          ...binding,
        });
        this.#addRecovery('remove-stale-binding', { mac, vlan, port: binding.port });
        this.bindings.upsert({ ...binding, port: toPort, updatedAt: now });
        this.#addRecovery('rebuild-binding', { mac, vlan, port: toPort });
      } else {
        this.bindings.upsert({ ...binding, port: toPort, updatedAt: now });
        this.#addRecovery('remove-stale-binding', { mac, vlan, port: fromPort });
        this.#addRecovery('rebuild-binding', { mac, vlan, port: toPort });
      }
      return { action: 'allow', binding: this.bindings.get(mac, vlan), errors };
    }

    if (event.type === 'trust-change') {
      const { port, trusted } = event;
      this.#port(port).trusted = !!trusted;
      this.#addRecovery('audit-trust-config', { port, trusted: !!trusted });
      return { action: 'allow', port: { id: port, trusted: !!trusted }, errors };
    }

    if (event.type === 'tick') {
      const expired = this.bindings.expire(event.now);
      for (const binding of expired) {
        this.illegalLeases.push({ code: 'expired-lease', message: `租约过期未续租 ${binding.ip}`, ...binding });
        this.#addRecovery('remove-stale-binding', { mac: binding.mac, vlan: binding.vlan, port: binding.port });
        this.#client(binding.mac, binding.vlan).force('expired');
      }
      return { action: 'allow', expired, errors };
    }

    errors.push({ code: 'unknown-event', message: `未知事件 ${event.type}` });
    return { action: 'drop', errors };
  }

  // 按优先级排序的恢复顺序
  recoveryPlan() {
    return [...this.recovery].sort((a, b) => a.priority - b.priority);
  }

  report() {
    return {
      bindings: this.bindings.entries(),
      errorBindings: [...this.errorBindings],
      illegalLeases: [...this.illegalLeases],
      recovery: this.recoveryPlan(),
    };
  }
}
