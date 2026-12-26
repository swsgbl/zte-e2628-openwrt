// gen_e2628_infographics.cjs - the three infographics of the flashing tutorial, as HTML (1600x900).
//   node tools/infographics/gen_e2628_infographics.cjs docs/images/src
// then render each HTML file with a headless browser at 1600x900, device scale factor 2, into
// docs/images/<name>.png (the form the sibling project used: a local static server, a page opened
// through the DevTools protocol, Emulation.setDeviceMetricsOverride, Page.captureScreenshot).
// The numbers come from port/dts/zx279128s-zte-zxhn-e2628.dts (the 15 partitions), from the
// boot loader's own log lines (uboot-and-slots.md) and from the tools in tools/flash.
const fs = require('fs');
const path = require('path');

const outDir = process.argv[2] || 'docs/images/src';
fs.mkdirSync(outDir, { recursive: true });

const CSS = `
*{margin:0;padding:0;box-sizing:border-box}
body{width:1600px;height:900px;padding:56px 70px 48px;background:linear-gradient(160deg,#081830,#0B1E3A 55%,#0E2A50);
     font-family:"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#DCE8F2;display:flex;flex-direction:column;position:relative;overflow:hidden}
.kicker{color:#4FD8EB;font-size:23px;letter-spacing:6px;font-weight:600;margin-bottom:12px}
h1{font-size:48px;color:#fff;font-weight:800;line-height:1.2;margin-bottom:8px}
h1 b{color:#E5A64F}
.sub{color:#8FA8C0;font-size:23px;margin-bottom:28px}
.card{background:rgba(79,216,235,.05);border:1.5px solid rgba(79,216,235,.25);border-radius:18px;padding:22px 28px}
.ct{font-size:25px;color:#fff;font-weight:700;margin-bottom:14px}
.sw{display:inline-block;width:16px;height:16px;border-radius:4px;margin-right:10px;vertical-align:-2px}
.foot{margin-top:auto;display:flex;gap:22px;align-items:center;background:rgba(125,223,154,.08);
      border:1.5px solid rgba(125,223,154,.35);border-radius:14px;padding:14px 24px}
.foot.warn{background:rgba(224,122,122,.08);border-color:rgba(224,122,122,.45)}
.foot .m{font-size:21px;color:#7DDF9A;font-weight:700;white-space:nowrap}
.foot.warn .m{color:#E07A7A}
.foot p{color:#8FA8C0;font-size:20px;line-height:1.5}
.foot p b{color:#DCE8F2}
.repo{position:absolute;bottom:14px;right:70px;color:#5A7A96;font-size:17px;font-family:Consolas,monospace}
`;
const color = { a: '#8A9BAE', b: '#7DDF9A', tag: '#E5A64F', keep: '#E07A7A', data: '#4FD8EB' };
const REPO = 'zte-e2628-openwrt · docs/flashing-tutorial.md';

// ---------------------------------------------------------------- 01: the flash map
// one line per partition: name, MiB, class, what the port does with it
const parts = [
  ['bootloader', 1, 'keep', 'U-Boot（含它自己的环境区）', '只读'],
  ['tag', 1, 'keep', '出厂参数，含 MAC', '只读'],
  ['wifi', 1, 'keep', '无线校准数据，每台独有', '只读'],
  ['usercfg', 2, 'keep', '原厂的用户配置', '只读'],
  ['defcfg', 2, 'keep', '原厂的默认配置', '只读'],
  ['slot0（A 槽）', 30, 'a', '原厂系统 + 它的数据区：退路', '只读'],
  ['kernel2', 3.25, 'b', 'B 槽的内核区', '写'],
  ['rootfs', 17.875, 'b', 'B 槽的根文件系统区', '写'],
  ['slot1-header', 0.125, 'tag', 'B 槽的版本头：最后写', '最后写'],
  ['rootfs_data', 8.75, 'data', 'OpenWrt 的可写层（你的设置）', '写'],
  ['free', 44, 'keep', '原厂留着的空间', '只读'],
  ['cuInformbin', 5, 'keep', '联通定制组件', '只读'],
  ['spare', 5, 'keep', '原厂备用区', '只读'],
  ['cuInformconf', 1, 'keep', '联通定制组件的配置', '只读'],
  ['tail', 6, 'keep', '原厂留着的空间', '只读'],
];
const TOTAL = 128;
const BAR = 1460;                                   // pixels: 1600 minus the body's padding
const segs = parts.map(([n, m, c]) => {
  const w = Math.max((m / TOTAL * BAR), 7);         // the 128 KiB header gets a visible sliver
  const label = m >= 17 ? `<div class="bl">${n}<br><span>${m} MiB</span></div>` : (m >= 3 ? `<div class="bl v">${n}</div>` : '');
  return `<div class="seg" style="width:${w}px;background:${color[c]}" title="${n} ${m} MiB">${label}</div>`;
}).join('');
const line = ([n, m, c, what, wr]) => `
  <div class="lg"><span class="sw" style="background:${color[c]}"></span><b>${n}</b><span class="sz">${m} MiB</span><span class="wh">${what}</span><span class="wr ${c}">${wr}</span></div>`;
// down the left column first (the first eight partitions), then the right one: the order of the flash
const legend = `<div class="col">${parts.slice(0, 8).map(line).join('')}</div><div class="col">${parts.slice(8).map(line).join('')}</div>`;

const html1 = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><style>${CSS}
.bar{display:flex;height:104px;border-radius:14px;overflow:hidden;margin-bottom:18px;border:1.5px solid rgba(79,216,235,.25)}
.seg{position:relative;display:flex;align-items:center;justify-content:center;border-right:2px solid #0B1E3A;flex:none}
.bl{font-size:17px;font-weight:700;color:#081830;text-align:center;line-height:1.25;white-space:nowrap}
.bl span{font-size:14px;font-weight:600}
.bl.v{writing-mode:vertical-rl;transform:rotate(180deg);font-size:15px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:0 44px;margin-bottom:18px}
.col{display:flex;flex-direction:column}
.lg{display:grid;grid-template-columns:26px 132px 96px 1fr 64px;align-items:center;font-size:17px;line-height:1.5;padding:1px 0}
.lg .sz{white-space:nowrap}
.lg b{color:#fff;font-weight:600}.lg .sz{color:#8FA8C0}.lg .wh{color:#9FB6CC}
.lg .wr{text-align:right;font-weight:700}
.lg .wr.a{color:#8A9BAE}.lg .wr.b{color:#7DDF9A}.lg .wr.tag{color:#E5A64F}.lg .wr.keep{color:#E07A7A}.lg .wr.data{color:#4FD8EB}
.three{display:flex;gap:22px}
.three .card{flex:1;padding:16px 22px}
.three .t{font-size:22px;font-weight:700;margin-bottom:6px}
.three .a .t{color:#8A9BAE}.three .b .t{color:#7DDF9A}.three .tag .t{color:#E5A64F}
.three p{font-size:18px;line-height:1.5;color:#9FB6CC}
.three p b{color:#DCE8F2;font-weight:600}
</style></head>
<body>
<div class="kicker">ZXHN E2628 · 闪存分区图</div>
<h1>128 MiB：平时启动的 <b>B 槽</b> 换成 OpenWrt，<b>A 槽</b>里的原厂留作退路</h1>
<div class="sub">出厂时 A、B 两槽各有一份原厂系统，引导程序按版本头的序号选槽；红色和灰色的格子一个字节不写</div>
<div class="bar">${segs}</div>
<div class="grid">${legend}</div>
<div class="three">
  <div class="card a"><div class="t">A 槽 · 原厂</div><p>设备树里整个只读。<b>擦掉 B 槽的版本头，引导程序就回来启动它</b>——这条路实测过一次。</p></div>
  <div class="card b"><div class="t">B 槽 · OpenWrt</div><p>内核区 3.25 MiB + 根文件系统区 17.875 MiB，<b>后面是可写层</b>。写入后整槽回读、逐字节比对。</p></div>
  <div class="card tag"><div class="t">版本头 · 最后写</div><p>一个 128 KiB 的块。<b>没写它之前引导程序不认 B 槽</b>：断电、重启，都进 A 槽的原厂。</p></div>
</div>
<div class="foot"><div class="m">从不碰</div><p>U-Boot、A 槽、出厂参数、原厂配置、<b>无线校准数据</b>。 OpenWrt 的设备树把这些分区都设成只读，哪个进程都误写不到。</p></div>
<div class="repo">${REPO}</div>
</body></html>`;

// ---------------------------------------------------------------- 02: the flow and the safety nets
const step = (n, t, d, cls = '') => `<div class="step ${cls}"><div class="n">${n}</div><div class="t">${t}</div><p>${d}</p></div>`;
const arrow = '<div class="ar">→</div>';
const net = (t, d) => `<div class="net"><div class="nt">${t}</div><p>${d}</p></div>`;

const html2 = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><style>${CSS}
.flow{display:flex;align-items:stretch;margin-bottom:16px}
.step{flex:1;background:rgba(79,216,235,.05);border:1.5px solid rgba(79,216,235,.25);border-radius:16px;padding:16px 14px;display:flex;flex-direction:column}
.step .n{font-size:16px;color:#4FD8EB;font-weight:700;margin-bottom:6px;letter-spacing:2px}
.step .t{font-size:22px;color:#fff;font-weight:700;margin-bottom:6px;line-height:1.3}
.step p{font-size:16px;line-height:1.5;color:#9FB6CC}
.step p b{color:#DCE8F2;font-weight:600}
.step.trial{border-color:rgba(229,166,79,.45);background:rgba(229,166,79,.06)}
.step.trial .n{color:#E5A64F}
.step.sys{border-color:rgba(125,223,154,.45);background:rgba(125,223,154,.06)}
.step.sys .n{color:#7DDF9A}
.ar{display:flex;align-items:center;justify-content:center;width:30px;color:#4FD8EB;font-size:30px;font-weight:700;flex:none}
.pause{display:flex;align-items:center;gap:16px;margin:0 0 20px 4px;padding:12px 20px;border-radius:14px;
      background:rgba(229,166,79,.08);border:1.5px dashed rgba(229,166,79,.55);font-size:19px;line-height:1.5;color:#9FB6CC}
.pause b{color:#E5A64F;font-weight:700;white-space:nowrap}
.cols{display:flex;gap:28px}
.net{display:flex;align-items:center;gap:18px;background:rgba(79,216,235,.05);border:1.5px solid rgba(79,216,235,.25);border-radius:16px;padding:16px 22px;margin-bottom:14px}
.net .nt{font-size:26px;color:#4FD8EB;font-weight:800;flex:none}
.net p{font-size:19px;line-height:1.45;color:#9FB6CC}
.net p b{color:#DCE8F2;font-weight:600}
</style></head>
<body>
<div class="kicker">ZXHN E2628 · 刷机流程</div>
<h1>版本头最后写：检查全过，引导程序才会去选 <b>B 槽</b></h1>
<div class="sub">最近一次完整刷机 8 分 35 秒；每一道闸不过就停，停下来时 A 槽的原厂完好</div>
<div class="flow">
${step('第 1 步', '进 U-Boot，只读体检', '版本头、坏块、环境变量；坏块列表必须为空', '')}
${arrow}
${step('第 2 步', '擦掉 B 槽的版本头', '一个 128 KiB 的块，读回确认已擦空')}
${arrow}
${step('第 3 步', '写 B 槽，整槽比对', 'TFTP 传进内存，U-Boot 自己擦、写，<b>回读后逐字节比对</b>')}
${arrow}
${step('第 4 步', '试运行', '把 B 槽的内核读进内存直接启动，版本头还空着', 'trial')}
${arrow}
${step('第 5 步', '写版本头，重启', '检查全过才写；引导程序自己选槽、校验、启动', 'sys')}
</div>
<div class="pause"><b>试运行期间的一道暂停</b><span>串口上挂着"窗口捕捉"：板子要是自己重启，它一看到开机横幅就发 <b style="color:#DCE8F2">1</b> 抓住那 3 秒窗口，让板子停在 U-Boot——原厂系统不起来，B 槽就不会被它覆盖。</span></div>
<div class="cols">
  <div style="flex:1">
    ${net('01', '先擦版本头，再写槽体')}
    ${net('02', 'TFTP 传完核对字节数，少一个字节就停')}
    ${net('03', '写之前 <b>nand bad</b> 必须是空的（写会跳过坏块，后面全移位）')}
  </div>
  <div style="flex:1">
    ${net('04', 'cmp.b 看不到 U-Boot 说"全部相同"就停')}
    ${net('05', '防火墙规则集刷前刷后逐字比对：2,438 行，0 行差异')}
    ${net('06', '版本头写两遍：一遍从运行着的系统写，一遍让 U-Boot 自己写')}
  </div>
</div>
<div class="foot warn"><div class="m">最要紧的一条</div><p>原厂系统启动约 <b>30 秒</b>后会整份覆盖 B 槽，连 OpenWrt 的设置一起。版本头空着的那段时间里<b>不能断电，也不能让原厂系统启动</b>。</p></div>
<div class="repo">${REPO}</div>
</body></html>`;

// ---------------------------------------------------------------- 03: the four serial pads
// the photo is the cropped board photo next to this script (label and bar code cut off)
const photo = path.join(__dirname, '03-serial-pads-photo.png');
const photoUri = 'data:image/png;base64,' + fs.readFileSync(photo).toString('base64');
const pad = (n, x, cls = '') => `<div class="pin ${cls}" style="left:${x}%"><div class="num">${n}</div><div class="line"></div></div>`;
const html3 = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><style>${CSS}
.cols{display:flex;gap:36px;flex:1;min-height:0}
.photo{position:relative;width:850px;flex:none;border-radius:18px;overflow:hidden;border:1.5px solid rgba(79,216,235,.3);align-self:flex-start}
.photo img{display:block;width:100%}
.pin{position:absolute;top:0;height:100%;width:0}
.pin .num{position:absolute;top:14px;left:-26px;width:52px;height:52px;border-radius:50%;background:#4FD8EB;color:#081830;
          font-size:27px;font-weight:800;display:flex;align-items:center;justify-content:center;box-shadow:0 0 0 4px rgba(8,24,48,.55)}
.pin.vcc .num{background:#E07A7A;color:#fff}
.pin .line{position:absolute;top:70px;height:318px;width:3px;left:-1.5px;background:rgba(79,216,235,.85)}
.pin.vcc .line{background:rgba(224,122,122,.9)}
.right{flex:1;display:flex;flex-direction:column;gap:14px}
table{border-collapse:collapse;width:100%}
td{padding:9px 10px;font-size:19px;line-height:1.4;border-bottom:1px solid rgba(79,216,235,.15);vertical-align:middle}
td.n{width:52px;text-align:center;font-weight:800;font-size:21px}
td.k{width:150px;color:#fff;font-weight:600}
td.w{color:#9FB6CC}
td.w b{color:#DCE8F2;font-weight:600}
.vcc td.n{color:#E07A7A}.vcc td.k{color:#E07A7A}
.rule{display:flex;gap:12px;align-items:flex-start;font-size:18px;line-height:1.5;color:#9FB6CC}
.rule i{font-style:normal;color:#4FD8EB;font-weight:800;font-size:20px;flex:none;width:26px}
.rule b{color:#DCE8F2;font-weight:600}
</style></head>
<body>
<div class="kicker">ZXHN E2628 · 串口</div>
<h1>板子背面的 <b>四个焊盘</b>：方形的是电源，永远不接</h1>
<div class="sub">没有丝印。从方形焊盘那头数起是 1 到 4 号；3.3 V 电平，115200 8N1</div>
<div class="cols">
  <div class="photo"><img src="${photoUri}" alt="板子背面的四个串口焊盘">
    ${pad(1, 20.6, 'vcc')}${pad(2, 39.3)}${pad(3, 57.0)}${pad(4, 76.5)}
  </div>
  <div class="right">
    <div class="card">
      <table>
        <tr class="vcc"><td class="n">1</td><td class="k">方形 · 电源</td><td class="w"><b>不接。</b>USB-TTL 的电源线拔掉或用胶布包住</td></tr>
        <tr><td class="n">2</td><td class="k">板子的 TX</td><td class="w">接模块的 <b>RX</b></td></tr>
        <tr><td class="n">3</td><td class="k">板子的 RX</td><td class="w">接模块的 <b>TX</b></td></tr>
        <tr><td class="n">4</td><td class="k">GND</td><td class="w">接模块的 <b>GND</b></td></tr>
      </table>
    </div>
    <div class="rule"><i>1</i><span>模块上有 5V / 3.3V 跳线的，放到 <b>3.3V</b>；只接 GND、RX、TX 三根线</span></div>
    <div class="rule"><i>2</i><span>怕接错就先只接 <b>GND 和模块的 RX（2 号）</b>，上电只收不发；看到 U-Boot 的启动文字，再接下一根</span></div>
    <div class="rule"><i>3</i><span>接对以后上电：<b>Press 1 means entering boot mode</b> 这行之后正好 3 秒——发一个 1 才进得了 U-Boot</span></div>
  </div>
</div>
<div class="foot"><div class="m">2 号和 4 号实测</div><p>接上、上电，U-Boot 的启动文字就出来了；3 号接上以后能和 U-Boot 对话。<b>1 号是电源这一点是按走线推的</b>，没有量过——反正不接。</p></div>
<div class="repo">${REPO}</div>
</body></html>`;

const files = { '01-partition-map.html': html1, '02-flashing-flow.html': html2, '03-serial-pads.html': html3 };
for (const [name, html] of Object.entries(files)) {
  fs.writeFileSync(path.join(outDir, name), html);
  console.log('wrote', path.join(outDir, name), html.length, 'bytes');
}
