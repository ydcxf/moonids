"use strict";

const engine = (async () => {
  const file = await fetch("web.wasm");
  if (!file.ok) throw new Error("无法加载 Wasm 引擎，请刷新重试。");
  const { instance } = await WebAssembly.instantiate(await file.arrayBuffer());
  return instance.exports;
})();

self.onmessage = async ({ data }) => {
  try {
    const wasm = await engine;
    wasm.reset();
    for (const byte of new TextEncoder().encode(JSON.stringify(data))) wasm.send(byte);
    const length = wasm.inspect_packet();
    const bytes = new Uint8Array(length);
    for (let i = 0; i < length; i++) bytes[i] = wasm.byte_at(i);
    self.postMessage(JSON.parse(new TextDecoder().decode(bytes)));
  } catch (error) {
    self.postMessage({ error: "未能完成计算。请检查输入，或刷新页面重试。", issues: [error.message] });
  }
};
