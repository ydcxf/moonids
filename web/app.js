"use strict";

const $ = id => document.getElementById(id);
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const examples = {
  http: {
    rule: 'alert http any any -> any 80 (msg:"Book lookup"; http.uri; content:"/books/"; pcre:"/^[0-9]{2}/R"; sid:1000001; rev:1;)',
    data: "GET /%62ooks/42?lang=zh HTTP/1.1\nHost: books.test\nUser-Agent: MoonIDS/1.0",
    port: 80, transport: "TCP", encoding: "http"
  },
  udp: {
    rule: 'alert udp any any -> any 9001 (msg:"Book tag"; content:"MB"; startswith; byte_test:1,=,3,0,relative; byte_jump:1,0,relative; content:"!"; within:1; sid:2000003; rev:1;)',
    data: "4d 42 03 61 62 63 21",
    port: 9001, transport: "UDP", encoding: "hex"
  },
  utf: {
    rule: 'alert tcp any any -> any 80 (msg:"Catalog label"; content:"ID="; pcre:"/(*UTF)(?<tag>\\p{Han}+)\\d{2}/R"; sid:3000001; rev:1;)',
    data: "ID=书架42  label=fiction",
    port: 80, transport: "TCP", encoding: "text"
  }
};
examples.miss = {...examples.http, data: examples.http.data.replace("42", "A7")};
let sample = "http", tab = "spans", result, worker, timeout;

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}
function payload() {
  let text = $("input").value;
  if ($("encoding").value === "hex") {
    const digits = text.replace(/\s/g, "");
    if (!/^(?:[0-9a-f]{2})*$/i.test(digits)) throw new Error("每个字节需要两位十六进制数，例如 4d 42 03。");
    return (digits.match(/../g) || []).map(pair => parseInt(pair, 16));
  }
  if ($("encoding").value === "http") {
    if (!text.includes("\n\n")) text = text.replace(/\n*$/, "") + "\n\n";
    text = text.replace(/\n/g, "\r\n");
  }
  return [...encoder.encode(text)];
}
function counts() {
  $("count").textContent = encoder.encode($("rule").value).length + " 字节";
  try { $("size").textContent = payload().length + " 字节"; }
  catch { $("size").textContent = "请检查十六进制输入"; }
}
function verdict(kind, symbol, title, note, sid) {
  $("verdict").className = "verdict " + kind;
  $("symbol").textContent = symbol;
  $("headline").textContent = title;
  $("subtitle").textContent = note;
  $("sid").textContent = sid ? "SID " + sid : "";
}
function updateTabs() {
  document.querySelectorAll("[data-tab]").forEach(el => {
    el.setAttribute("aria-pressed", el.dataset.tab === tab);
    el.disabled = !result || !!result.error;
  });
}
function displayBytes(bytes) {
  return decoder.decode(Uint8Array.from(bytes)).replace(/[\x00-\x1f\x7f]/g, c => {
    if (c === "\n") return "↵";
    if (c === "\r") return "␍";
    return "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0");
  });
}
function bufferView(pane, name, bytes) {
  const regions = result.regions.filter(r => r.buffer === name);
  const title = node("div", undefined, "row buffer");
  title.append(node("strong", name), node("span", bytes.length + " 字节"));
  pane.append(title);
  const line = node("div", undefined, "decoded");
  const grid = node("div", undefined, "grid");
  grid.setAttribute("aria-label", "每格上方为十进制偏移，下方为字节的十六进制值");
  const colors = new Array(bytes.length).fill("");
  regions.forEach((r, i) => {
    for (let j = r.start; j < r.end; j++) colors[j] = "color" + i % 4;
  });
  for (let start = 0; start < bytes.length;) {
    let end = start + 1;
    while (end < bytes.length && colors[end] === colors[start]) end++;
    line.append(node("span", displayBytes(bytes.slice(start,end)), colors[start]));
    start = end;
  }
  pane.append(line);
  bytes.slice(0, 256).forEach((byte, index) => {
    const cell = node("div", undefined, colors[index]);
    cell.append(node("small",index), node("code",byte.toString(16).padStart(2,"0").toUpperCase()));
    cell.title = "偏移 " + index + " · " + displayBytes([byte]);
    grid.append(cell);
  });
  pane.append(grid);
  if (bytes.length > 256) pane.append(node("p", "字节格仅展示前 256 字节。"));
  if (regions.length) {
    const table = node("div", undefined, "ranges");
    const head = node("div");
    for (const column of ["区间","匹配内容","长度"]) head.append(node("span",column));
    table.append(head);
    regions.forEach((r, i) => {
      const row = node("div");
      const label = node("span", "[" + r.start + ", " + r.end + ")", "color" + i % 4);
      row.append(label, node("code",displayBytes(bytes.slice(r.start,r.end))), node("span",(r.end-r.start)+" B"));
      table.append(row);
    });
    pane.append(table);
  }
}
function render() {
  const pane = $("pane");
  pane.replaceChildren();
  updateTabs();
  if (!result || result.error) return;
  if (tab === "json") {
    const json = result.alerts.map(alert => JSON.stringify(alert,null,2)).join("\n") || "[]";
    const copy = node("button","复制 JSON","copy");
    copy.onclick = async () => {
      try { await navigator.clipboard.writeText(json); copy.textContent = "已复制"; }
      catch { copy.textContent = "请手动选中下方 JSON 复制"; }
    };
    pane.append(copy,node("pre",json));
  } else if (tab === "steps") {
    const steps = node("ol", undefined, "steps");
    for (const step of result.steps) {
      const mark = step.match(/^\[(\w+)\] /);
      const li = node("li",undefined,mark ? mark[1] : "");
      li.append(node("span",mark ? mark[1] : "·"),node("code",step.replace(/^\[\w+\] /,"")));
      steps.append(li);
    }
    pane.append(steps);
  } else {
    for (const [name,bytes] of Object.entries(result.buffers)) bufferView(pane,name,bytes);
    if (!result.regions.length) pane.prepend(node("p", "本次没有可标注的字节区间，可切换到匹配步骤查看原因。"));
  }
}
function finish(data) {
  clearTimeout(timeout);
  $("run").disabled = false;
  result = data;
  if (data.error) {
    verdict("bad", "!", "未完成检测", data.error);
  } else if (data.alerts.length) {
    verdict("hit", "✓", "规则命中", data.alerts[0].alert.signature + " · " + data.regions.length + " 个匹配区间", data.sid);
  } else {
    verdict("miss", "–", "未触发告警", "请查看匹配步骤，定位未通过的条件。", data.sid);
    tab = "steps";
  }
  $("issues").hidden = !data.issues?.length;
  $("issues").textContent = (data.issues || []).join("\n");
  render();
  if (data.error) $("pane").append(node("p", "检查规则、协议和输入格式，或重置示例后再试。"));
}
function stop() {
  clearTimeout(timeout);
  if (worker) worker.terminate();
  worker = null;
  $("run").disabled = false;
}
function run() {
  stop();
  try {
    const bytes = payload();
    if (bytes.length > 8192) throw new Error("报文上限为 8192 字节。");
    const data = {rule: $("rule").value, bytes, transport: $("transport").value, port: Number($("port").value)};
    $("run").disabled = true;
    $("issues").hidden = true;
    result = null;
    render();
    verdict("", "…", "正在检测", "在浏览器内运行 MoonBit");
    worker = new Worker("worker.js");
    worker.onmessage = event => finish(event.data);
    worker.onerror = () => finish({error:"无法启动 Worker。请通过 HTTP 或 HTTPS 打开此页。"});
    timeout = setTimeout(() => {stop(); finish({error:"运行时间超过 12 秒，已停止。请缩短输入后重试。"});},12000);
    worker.postMessage(data);
  } catch (err) { finish({error:err.message}); }
}
function loadExample(key) {
  sample = key;
  tab = "spans";
  const item = examples[key];
  document.querySelectorAll("[data-sample]").forEach(el => el.setAttribute("aria-pressed",el.dataset.sample === key));
  $("rule").value = item.rule;
  $("input").value = item.data;
  for (const field of ["transport","port","encoding"]) $(field).value = item[field];
  counts();
  run();
}
document.querySelectorAll("[data-sample]").forEach(el => el.onclick = () => loadExample(el.dataset.sample));
document.querySelectorAll("[data-tab]").forEach(el => el.onclick = () => {tab = el.dataset.tab; render();});
document.querySelector(".editor").addEventListener("input", () => {
  stop();
  counts();
  result = null;
  $("issues").hidden = true;
  verdict("", "·", "输入已更改", "运行检测，查看新结果。");
  render();
});
$("run").onclick = run;
$("reset").onclick = () => loadExample(sample);
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {e.preventDefault();run();}
});
loadExample(sample);
