// Option 82 (Relay Agent Information) 解析与校验。
// 这里只做纯数据建模：option82 表示为 [{ circuitId, remoteId }]，
// 数组长度 > 1 表示报文中出现重复的 Option 82（典型伪造/异常场景）。

export function normalizeOption82(option82) {
  if (option82 == null) return [];
  const list = Array.isArray(option82) ? option82 : [option82];
  return list.map((entry) => ({
    circuitId: String(entry?.circuitId ?? ''),
    remoteId: String(entry?.remoteId ?? ''),
  }));
}

export function validateOption82(entries, { port, vlan }) {
  const errors = [];
  if (entries.length > 1) {
    errors.push({
      code: 'duplicate-option82',
      message: `报文包含 ${entries.length} 个 Option 82，疑似伪造或异常中继`,
      port,
      vlan,
    });
  }
  for (const entry of entries) {
    if (!entry.circuitId && !entry.remoteId) {
      errors.push({
        code: 'empty-option82',
        message: 'Option 82 缺少 circuit-id 与 remote-id',
        port,
        vlan,
      });
    }
  }
  return errors;
}
