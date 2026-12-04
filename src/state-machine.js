// 每个客户端 (mac@vlan) 的 DHCP 状态机。
// 状态：init -> selecting -> requesting -> bound -> renewing -> bound
//      任意 -> released / expired / init(nak)

const TRANSITIONS = {
  init: { discover: 'selecting', request: 'requesting' },
  selecting: { request: 'requesting', discover: 'selecting' },
  requesting: { ack: 'bound', nak: 'init', request: 'requesting' },
  bound: { request: 'renewing', release: 'released', decline: 'init' },
  renewing: { ack: 'bound', nak: 'init', request: 'renewing' },
  released: { discover: 'selecting', request: 'requesting' },
  expired: { discover: 'selecting', request: 'requesting' },
};

export class ClientStateMachine {
  constructor(mac, vlan) {
    this.mac = mac;
    this.vlan = vlan;
    this.state = 'init';
  }

  transition(messageType) {
    const next = TRANSITIONS[this.state]?.[messageType];
    if (!next) {
      return {
        ok: false,
        state: this.state,
        error: {
          code: 'invalid-transition',
          message: `状态 ${this.state} 不允许处理 ${messageType}`,
          mac: this.mac,
          vlan: this.vlan,
        },
      };
    }
    this.state = next;
    return { ok: true, state: this.state };
  }

  force(state) {
    this.state = state;
  }
}
