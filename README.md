# dhcp-snooping-option82-validator

验证 DHCP snooping、Option 82 和信任端口的纯软件状态机仿真。

> **说明：本项目不发送、接收或构造任何真实 DHCP 报文，也不进行任何网络 I/O。**
> 所有"报文"与"事件"都是内存中的普通 JavaScript 对象，用于离线验证
> snooping 策略逻辑（绑定计算、非法租约检测、恢复顺序）。

## 功能

- **Option 82 校验**：识别客户端伪造的 Option 82（非信任端口携带即丢弃）、
  重复 Option 82、空 circuit-id/remote-id。
- **信任端口模型**：非信任端口上的服务器报文（offer/ack/nak）判为 rogue
  server 并丢弃；信任状态可通过 `trust-change` 事件动态切换。
- **绑定表**：以 `mac@vlan` 为键记录 ip/端口/租约到期时间，支持续租更新、
  tick 过期清理。
- **端口迁移与复用**：客户端换端口时旧绑定标记为 stale 并重建；同端口
  新客户端上线使旧绑定失效（port-reuse）。
- **输出**：每个请求返回 `{ action, state, binding, errors }`；全局
  `report()` 给出错误绑定、非法租约和按优先级排序的恢复顺序
  （quarantine → remove-stale-binding → clear-illegal-lease →
  rebuild-binding → audit-trust-config）。

## 用法

```js
import { DHCPSnooping } from './src/snooping.js';

const engine = new DHCPSnooping({
  ports: [
    { id: 'gi1/0/1', trusted: false }, // 接客户端
    { id: 'gi0/1', trusted: true },    // 上联网口
  ],
});

engine.handleMessage({ type: 'discover', mac: 'aa:..:01', port: 'gi1/0/1', vlan: 10, now: 0 });
engine.handleMessage({ type: 'offer', mac: 'aa:..:01', ip: '10.0.0.10', port: 'gi0/1', vlan: 10, now: 0 });
engine.handleMessage({ type: 'request', mac: 'aa:..:01', ip: '10.0.0.10', port: 'gi1/0/1', vlan: 10, now: 0 });
const ack = engine.handleMessage({ type: 'ack', mac: 'aa:..:01', ip: '10.0.0.10', port: 'gi0/1', vlan: 10, leaseSeconds: 3600, now: 0 });
// ack.binding => { mac, ip, port, vlan, leaseSeconds, expiresAt, updatedAt }

engine.handleEvent({ type: 'port-migration', mac: 'aa:..:01', fromPort: 'gi1/0/1', toPort: 'gi1/0/2', vlan: 10, now: 50 });
engine.handleEvent({ type: 'trust-change', port: 'gi0/1', trusted: false });
engine.handleEvent({ type: 'tick', now: 7200 }); // 租约过期清扫

console.log(engine.report()); // { bindings, errorBindings, illegalLeases, recovery }
```

## 测试

```sh
node --test
```

覆盖：伪造 Option 82、重复 Option 82、rogue server、非法租约、租约更新/过期、
端口迁移（报文驱动与显式事件）、端口复用、信任切换、恢复顺序。

## 目录

- `src/option82.js` — Option 82 解析与校验
- `src/binding-table.js` — 绑定表
- `src/state-machine.js` — 客户端 DHCP 状态机
- `src/snooping.js` — 主引擎
- `test/snooping.test.js` — node:test 测试
