// DHCP snooping 绑定表：key 为 mac@vlan，记录 ip/端口/租约。

export class BindingTable {
  constructor() {
    this.byClient = new Map(); // `${mac}@${vlan}` -> binding
  }

  static key(mac, vlan) {
    return `${mac}@${vlan}`;
  }

  get(mac, vlan) {
    return this.byClient.get(BindingTable.key(mac, vlan)) ?? null;
  }

  findByPort(port, vlan) {
    const result = [];
    for (const binding of this.byClient.values()) {
      if (binding.port === port && binding.vlan === vlan) result.push(binding);
    }
    return result;
  }

  upsert(binding) {
    this.byClient.set(BindingTable.key(binding.mac, binding.vlan), { ...binding });
    return this.get(binding.mac, binding.vlan);
  }

  remove(mac, vlan) {
    return this.byClient.delete(BindingTable.key(mac, vlan));
  }

  expire(now) {
    const expired = [];
    for (const [key, binding] of this.byClient) {
      if (binding.expiresAt <= now) {
        expired.push(binding);
        this.byClient.delete(key);
      }
    }
    return expired;
  }

  entries() {
    return [...this.byClient.values()].map((b) => ({ ...b }));
  }
}
