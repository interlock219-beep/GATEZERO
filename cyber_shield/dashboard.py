"""One unified, self-contained frosted-glass Cyber Shield workspace."""

from __future__ import annotations

import html
import json
from pathlib import Path

from features import _check_output_file

CSP_OFFLINE = ("default-src 'none'; script-src 'unsafe-inline'; "
               "style-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; "
               "frame-src 'none'; object-src 'none'; font-src 'none'; "
               "base-uri 'none'; form-action 'none'")
CSP_APP = ("default-src 'none'; script-src 'unsafe-inline'; "
           "style-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; "
           "frame-src 'none'; object-src 'none'; font-src 'none'; "
           "base-uri 'none'; form-action 'self'")
UPGRADE_URL = "https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/"

HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="__CSP__">
<title>__TITLE__</title>
<style>
:root{--bg:#04070f;--panel:rgba(15,23,42,.58);--panel2:rgba(30,41,59,.42);--line:rgba(255,255,255,.14);--fg:#eef5ff;--mut:#a3b4cd;--ok:#4ef2ba;--bad:#ff6b8a;--acc:#9bbcff;--warn:#ffc46b;--dim:#5a6b86;--hair:rgba(255,255,255,.14);--hair-soft:rgba(255,255,255,.08)}
*{box-sizing:border-box}
html{color-scheme:dark;background:#04070f}
body{margin:0;color:var(--fg);font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;min-height:100vh;background:radial-gradient(1100px 720px at 78% -12%,rgba(45,212,191,.22),transparent 58%),radial-gradient(900px 620px at 4% 2%,rgba(99,102,241,.26),transparent 60%),radial-gradient(1000px 760px at 50% 112%,rgba(14,165,233,.14),transparent 62%),linear-gradient(180deg,#060b18 0,#04070f 54%,#03050b 100%);background-attachment:fixed;-webkit-font-smoothing:antialiased}
body:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;background:linear-gradient(180deg,rgba(255,255,255,.035),transparent 20%,transparent 76%,rgba(0,0,0,.22))}
.glass,.card{position:relative;background:rgba(15,23,42,.58);border:1px solid rgba(255,255,255,.14);border-radius:18px;box-shadow:inset 0 1px 0 rgba(255,255,255,.14),0 20px 56px rgba(0,0,0,.32);backdrop-filter:blur(18px) saturate(140%);-webkit-backdrop-filter:blur(18px) saturate(140%)}
.glass:before,.card:before{content:"";position:absolute;left:14px;right:14px;top:0;height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.62),transparent);opacity:.5;pointer-events:none}
.topbar{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:16px;padding:10px 18px;border-radius:0;border-width:0 0 1px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:11px;min-width:0;flex:1 1 320px}
.mark{display:grid;place-items:center;width:34px;height:34px;flex:0 0 auto;border-radius:11px;background:linear-gradient(145deg,rgba(78,242,186,.24),rgba(99,102,241,.20));border:1px solid rgba(255,255,255,.16);color:#b9ffe8;font-weight:800;letter-spacing:-.04em;box-shadow:inset 0 1px 0 rgba(255,255,255,.20)}
.brand-copy{min-width:0}
h1{font-size:14px;margin:0;letter-spacing:.09em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;background:linear-gradient(100deg,#f7fbff 0,#c8dcff 55%,#9df2d8 100%);-webkit-background-clip:text;background-clip:text;color:transparent}
.brand-sub{margin:2px 0 0;color:var(--mut);font-size:10px;letter-spacing:.03em}
h2{font-size:13px;margin:0;letter-spacing:.02em}
h3{font-size:12px;margin:0 0 6px;color:var(--fg)}
.top-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
.file-badge{max-width:230px;padding:5px 10px;border-radius:999px;background:rgba(255,255,255,.06);border:1px solid var(--hair);color:#d9e8ff;font-size:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pill,.badge{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;border:1px solid var(--hair);background:rgba(255,255,255,.055);color:#cfe1ff;font-size:10px;letter-spacing:.05em;text-transform:uppercase;white-space:nowrap;backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.pill{color:var(--ok);border-color:rgba(78,242,186,.30);background:rgba(16,42,36,.55)}
.badge.ok{color:var(--ok);border-color:rgba(78,242,186,.28);background:rgba(16,42,36,.58)}
.badge.info{color:var(--acc);border-color:rgba(155,188,255,.30);background:rgba(21,33,58,.58)}
.badge.warn{color:var(--warn);border-color:rgba(255,196,107,.30);background:rgba(44,35,20,.58)}
.quick{display:flex;gap:6px;flex-wrap:wrap}
.quick a,.btn,button{font:inherit;color:var(--fg);text-decoration:none;background:rgba(255,255,255,.055);border:1px solid var(--hair);border-radius:9px;padding:6px 10px;cursor:pointer;white-space:nowrap;transition:.16s ease;box-shadow:inset 0 1px 0 rgba(255,255,255,.10);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.quick a:hover,.btn:hover,button:hover{border-color:rgba(255,255,255,.28);background:rgba(255,255,255,.10)}
.quick a.disabled,.btn.disabled{opacity:.38;pointer-events:none}
.upgrade-link,.upgrade-cta{color:#fff7df !important;background:rgba(255,196,107,.10);border-color:rgba(255,196,107,.34)}
.upgrade-link:hover,.upgrade-cta:hover{background:rgba(255,196,107,.18);border-color:rgba(255,196,107,.55)}
.btn.primary,button.primary{background:linear-gradient(135deg,rgba(39,122,112,.72),rgba(25,66,79,.72));border-color:rgba(78,242,186,.34);color:#e7fff8;box-shadow:inset 0 1px 0 rgba(255,255,255,.18),0 8px 24px rgba(29,91,87,.26)}
button:focus-visible,input:focus-visible,summary:focus-visible,a:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.shell{position:relative;z-index:1;max-width:1920px;margin:0 auto;padding:12px 18px 28px}
.notice-banner{margin:0 0 10px;padding:9px 12px;border-radius:11px;border:1px solid rgba(255,107,138,.30);background:rgba(255,107,138,.10);color:#ffd7df}
.layout{display:grid;grid-template-columns:260px minmax(0,1fr);gap:12px;align-items:start}
.side{display:grid;gap:12px;align-content:start;min-width:0}
.side-card{padding:13px}
.side-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}
.drop{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;min-height:182px;padding:16px 12px;border:1px dashed rgba(255,255,255,.24);border-radius:14px;background:rgba(255,255,255,.035);cursor:pointer;transition:.16s ease;outline:none}
.drop:hover,.drop.over{border-color:rgba(78,242,186,.58);background:rgba(78,242,186,.075);transform:translateY(-1px)}
.drop:focus-visible{outline:2px solid var(--acc);outline-offset:3px}
.drop-mark{display:grid;place-items:center;width:42px;height:42px;margin-bottom:9px;border-radius:13px;background:linear-gradient(145deg,rgba(78,242,186,.20),rgba(155,188,255,.14));border:1px solid rgba(255,255,255,.16);color:var(--ok);font-size:24px;line-height:1}
.drop strong{font-size:12px;line-height:1.3}
.drop-sub{color:var(--mut);margin-top:4px;font-size:10px}
.drop-meta{margin-top:10px;color:#8194b1;font-size:9px;letter-spacing:.04em;text-transform:uppercase}
.action-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:10px}
.status{color:var(--mut);font-size:10px;margin:8px 0 0;min-height:14px}
.summary-mini{display:grid;gap:6px}
.summary-mini>div{min-width:0;padding:8px 10px;background:rgba(8,18,30,.46);border:1px solid rgba(255,255,255,.09);border-radius:10px}
.summary-mini b{display:block;font-size:15px;color:var(--ok);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.summary-mini span{display:block;color:var(--mut);font-size:9px;margin-top:2px;text-transform:uppercase;letter-spacing:.04em;line-height:1.25}
.guard-list{display:grid;gap:5px}
.guard-list span{padding:6px 8px;border-radius:8px;background:rgba(4,10,20,.40);border:1px solid rgba(255,255,255,.08);color:#c7d7ee;font-size:10px}
.main{min-width:0}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.kpi{padding:12px 14px;overflow:hidden}
.kpi b{display:block;font-size:21px;line-height:1.1;color:var(--ok);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;text-shadow:0 0 18px rgba(78,242,186,.20)}
.kpi.blue b{color:var(--acc);text-shadow:0 0 18px rgba(155,188,255,.20)}
.kpi.amber b{color:var(--warn);text-shadow:0 0 18px rgba(255,196,107,.20)}
.kpi span{display:block;margin-top:4px;color:var(--mut);font-size:9px;text-transform:uppercase;letter-spacing:.06em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.note{color:var(--mut);font-size:10px;margin:8px 0 0;line-height:1.5}
.workspace{display:grid;grid-template-columns:minmax(0,55fr) minmax(0,45fr);gap:12px;margin-top:12px}
.card{padding:13px;min-width:0}
.graph-card,.timeline-card{min-height:430px;position:relative;overflow:hidden}
.card-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:9px}
.sub{margin:2px 0 0;color:var(--mut);font-size:10px}
svg{display:block;width:100%;border-radius:11px;border:1px solid rgba(255,255,255,.08);background:radial-gradient(650px 420px at 50% 45%,rgba(18,35,60,.55) 0,rgba(5,10,20,.72) 72%)}
#net{height:352px;cursor:grab;touch-action:none}#net.dragging{cursor:grabbing}
#tl{height:268px}
.wire{fill:none;stroke-linecap:round;transition:opacity .18s,stroke .18s,stroke-width .18s}
.wire.dim{opacity:.08}.wire.lit{opacity:1;stroke-width:2.4}
.node{cursor:pointer;transition:opacity .18s}.node.dim{opacity:.16}
.node circle{stroke:#0a101c;stroke-width:2;transition:r .18s,stroke .18s,filter .18s}
.node:hover circle,.node.selected circle{stroke:#fff;stroke-width:3}
.node text{font-size:10px;fill:#d5e2f5;paint-order:stroke;stroke:#080d16;stroke-width:3px;pointer-events:none}
.inspector{position:absolute;right:13px;top:66px;width:252px;max-height:330px;overflow:auto;background:rgba(15,23,42,.80);border:1px solid rgba(255,255,255,.18);border-radius:13px;padding:11px;z-index:9;box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 18px 44px rgba(0,0,0,.55);backdrop-filter:blur(18px) saturate(140%);-webkit-backdrop-filter:blur(18px) saturate(140%)}
.insp-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px}
.insp-head b{font-size:12px}.insp-head span{font-size:9px;color:var(--mut)}
.insp-close{border:0;background:transparent;padding:2px 6px;color:var(--mut);box-shadow:none}
.params{display:grid;gap:4px;margin:7px 0}
.params div{display:flex;justify-content:space-between;gap:8px;padding:4px 6px;background:rgba(4,10,20,.42);border:1px solid rgba(255,255,255,.08);border-radius:6px}
.params span{color:var(--mut);font-size:9px}.params b{font-size:10px;max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.insp-stat{margin:8px 0;color:var(--ok);font-size:10px}.chips{display:flex;flex-wrap:wrap;gap:5px}
.chip{font-size:9px;padding:3px 6px;border-radius:999px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.13);color:#d5e2f5}
.chip em{color:var(--warn);font-style:normal}
.modebar{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.segmented{display:inline-flex;padding:3px;background:rgba(4,10,20,.42);border:1px solid var(--hair-soft);border-radius:10px;gap:3px}
.seg{border:0;background:transparent;padding:5px 8px;font-size:10px;color:var(--mut);box-shadow:none}
.seg.active{background:rgba(255,255,255,.10);color:var(--fg);box-shadow:inset 0 0 0 1px rgba(255,255,255,.18)}
.thresh{font-size:10px;color:var(--warn)}
.scrub-row{display:flex;align-items:center;gap:6px;margin-top:8px;flex-wrap:wrap}
.scrub-row input[type=range]{flex:1;min-width:110px;accent-color:var(--ok)}
.legend{display:flex;gap:12px;flex-wrap:wrap;color:var(--mut);font-size:10px;margin-top:6px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px}
.grid{stroke:rgba(255,255,255,.07);stroke-width:1}.thr-line{stroke-dasharray:5 5;stroke:#ffc46b;stroke-width:1.2}.sel-line{stroke:#ffffff;stroke-opacity:.35;stroke-width:1}
.threat-card{margin-top:12px}
.table-scroll{width:100%;overflow-x:auto;border-radius:11px;border:1px solid rgba(255,255,255,.12);background:rgba(4,10,20,.28)}
table{width:100%;min-width:960px;border-collapse:collapse;font-size:11px;background:transparent}
th,td{padding:8px 10px;border-bottom:1px solid rgba(255,255,255,.08);text-align:left;white-space:nowrap;max-width:320px;overflow:hidden;text-overflow:ellipsis}
th{color:var(--mut);font-weight:600;font-size:9px;text-transform:uppercase;letter-spacing:.04em;background:rgba(15,23,42,.78);position:sticky;top:0}
tr:last-child td{border-bottom:0}
.deep-card{margin-top:12px;padding:0;overflow:hidden}
.deep-card summary{cursor:pointer;padding:12px 14px;font-weight:600;letter-spacing:.03em;list-style:none;display:flex;justify-content:space-between;align-items:center}
.deep-card summary::-webkit-details-marker{display:none}
.deep-card summary::after{content:'+';color:var(--acc);font-size:16px}
.deep-card[open] summary::after{content:'−'}
.arch-body{padding:0 14px 14px}
.arch-flow{display:flex;align-items:stretch;gap:0;overflow-x:auto;padding:6px 2px 10px}
.step{min-width:168px;max-width:210px;flex:1;background:rgba(4,10,20,.38);border:1px solid rgba(255,255,255,.10);border-radius:11px;padding:10px;transition:.18s;opacity:.48}
.step.active{opacity:1;border-color:rgba(78,242,186,.34);background:linear-gradient(150deg,rgba(16,43,40,.68),rgba(13,26,41,.58));box-shadow:inset 0 1px 0 rgba(255,255,255,.12),0 0 18px rgba(78,242,186,.14)}
.step.hot{opacity:1;border-color:rgba(255,196,107,.40);box-shadow:0 0 20px rgba(255,196,107,.15)}
.step small{display:block;color:var(--mut);font-size:9px;text-transform:uppercase;letter-spacing:.06em}
.step b{display:block;margin:4px 0;font-size:11px}.step em{display:block;color:var(--acc);font-size:9px;font-style:normal;min-height:13px}
.arrow{display:flex;align-items:center;color:#43536d;font-size:16px;padding:0 4px;flex:0 0 auto}
.arrow.active{color:var(--ok);text-shadow:0 0 10px var(--ok)}
.lower{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px;margin-top:10px}
[hidden]{display:none!important}
@media(max-width:1280px){.layout{grid-template-columns:238px minmax(0,1fr)}.workspace{grid-template-columns:1fr}.graph-card,.timeline-card{min-height:0}.lower{grid-template-columns:1fr}}
@media(max-width:920px){.layout{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.top-meta{flex:1 1 100%}}
</style></head><body>
<header class="topbar glass">
 <div class="brand"><span class="mark">GZ</span><div class="brand-copy"><h1>GATEZERO / CYBER SHIELD</h1><p class="brand-sub">Compositional I* · one offline-first workspace</p></div></div>
 <div class="top-meta"><span class="file-badge" id="fileBadge">no active file</span><span class="pill">OFFLINE-FIRST (127.0.0.1)</span><span class="badge warn">LITE FREE EDITION</span></div>
 <nav class="quick" id="quickLinks" aria-label="Upgrade"><a class="upgrade-link" id="quickUpgrade" href="https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/" target="_blank" rel="noopener noreferrer">Get GateZero Pro ($49) for Unlimited Scans, Full Signatures &amp; Block Rules</a></nav>
</header>
<main class="shell">
 <p class="notice-banner" id="globalNotice" hidden></p>
 <div class="layout">
  <aside class="side">
   <section class="glass side-card" id="intakeCard">
    <div class="side-head"><h2>Local intake</h2><span class="badge ok">127.0.0.1</span></div>
    <form id="scanForm" method="post" action="/scan" enctype="multipart/form-data">
     <input id="file" name="file" type="file" accept=".log,.jsonl,.csv,text/plain,text/csv,application/json" hidden>
     <label id="drop" class="drop" for="file" tabindex="0" role="button">
      <span class="drop-mark" aria-hidden="true">+</span>
      <strong>Drop .log / .jsonl / .csv to Scan</strong>
      <span class="drop-sub">Drop .log / .jsonl / .csv file here or click to choose a file</span>
      <span class="drop-meta">128 MiB cap · 16 KiB lines</span>
     </label>
     <div class="action-row"><button class="btn primary" id="submit" type="submit">Scan offline</button></div>
     <p class="status" id="status" role="status">Lite Edition: scans first 5,000 lines locally. Nothing leaves this machine.</p>
     <noscript><p class="note">JavaScript is optional: choose a file and submit.</p></noscript>
    </form>
   </section>
   <section class="glass side-card">
    <div class="side-head"><h2>Recent Scan Summary</h2><span class="badge" id="scanState">idle</span></div>
    <div class="summary-mini" id="savingsGrid"></div>
    <p class="note" id="savingsNote"></p>
   </section>
   <section class="glass side-card">
    <div class="side-head"><h2>Local guards</h2><span class="badge ok">ON</span></div>
    <div class="guard-list"><span>basename-only · symlink rejected</span><span>same-origin loopback only</span><span>zero external assets / API calls</span></div>
   </section>
  </aside>
  <section class="main">
   <section class="kpis" id="kpis"></section>
   <section class="workspace">
    <div class="card graph-card">
     <div class="card-head"><div><h2>Active Signature Graph</h2><p class="sub">mint bricks · amber surprise · blue circuits · curved wires</p></div><button type="button" id="resetView">Reset view</button></div>
     <svg id="net" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 420" aria-label="Signature graph"></svg>
     <p class="note" id="graphNote"></p>
     <div class="inspector" id="inspector" hidden></div>
    </div>
    <div class="card timeline-card">
     <div class="card-head"><div><h2>Anomaly Timeline</h2><p class="sub" id="windowLabel"></p></div><span class="badge info" id="selectedBadge"></span></div>
     <div class="modebar"><div class="segmented" role="group" aria-label="Alert policy"><button type="button" class="seg active" id="modeReview">Alert / Review</button><button type="button" class="seg" id="modeBlock">Auto-Block &le;0.5% FPR</button></div><span class="thresh" id="threshLabel"></span></div>
     <svg id="tl" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 300" aria-label="Anomaly timeline"></svg>
     <div class="scrub-row"><button type="button" id="prevWin">&larr; 300</button><input id="windowStart" type="range" min="0" max="0" value="0" aria-label="Timeline window start"><button type="button" id="nextWin">300 &rarr;</button><button type="button" class="primary" id="nextSpike">Jump to Next Spike</button></div>
     <div class="legend"><span><i class="dot" style="background:var(--ok)"></i>risk score</span><span><i class="dot" style="background:var(--acc)"></i>surprise</span><span><i class="dot" style="background:var(--bad)"></i>alert</span><span><i class="dot" style="background:var(--warn)"></i>threshold</span></div>
     <p class="note" id="hover">Hover to inspect an event; click to pin it.</p>
     <p class="note" id="modeNote"></p>
    </div>
   </section>
   <section class="glass card threat-card">
    <div class="card-head"><div><h2>Detected Threats &amp; Attack Prevention Actions</h2><p class="sub">Grouped from this file's LOCAL_AUTO_BLOCK and ESCALATE verdicts</p></div><span class="badge warn" id="threatCount">0 groups</span></div>
    <div class="table-scroll"><table id="threats"></table></div>
    <div class="action-row"><a class="btn primary upgrade-cta" id="upgradeThreats" href="https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/" target="_blank" rel="noopener noreferrer">Get GateZero Pro ($49) for Unlimited Scans, Full Signatures &amp; Block Rules</a></div>
    <p class="note">Lite keeps the visual dashboard summary and the top five threat previews in memory. Full signature packs and block rules are available in GateZero Pro.</p>
   </section>
   <details class="glass deep-card" id="deepPanel">
    <summary>Benchmarks &amp; How It Works<span class="sub">release evidence · 6-step architecture</span></summary>
    <div class="arch-body">
     <div class="arch-flow" id="archFlow"></div>
     <p class="note">Highlighted steps follow the event selected on the timeline. Amber = surprising / firing path; green = always-on path.</p>
     <div class="lower">
      <div class="card"><div class="card-head"><div><h2>Benchmark comparison</h2><p class="sub">Full train/test release · train-calibrated threshold · test FPR shown honestly</p></div></div><div class="table-scroll"><table id="bench"></table></div><p class="note">The Alert/Review vs Auto-Block toggle changes only the visualization. Benchmark metrics are never recomputed.</p></div>
      <div class="card"><div class="card-head"><div><h2>Attack-family ledger</h2><p class="sub">Top volumes plus every zero-day (new) family · amber marks blind spots</p></div></div><div class="table-scroll"><table id="fam"></table></div><p class="note" id="unseen"></p></div>
     </div>
    </div>
   </details>
  </section>
 </div>
</main>
<script>
const D=__DATA__;
const C=__CONTEXT__;
const SVGNS='http://www.w3.org/2000/svg';
const $=id=>document.getElementById(id);
const fu=id=>'url'+'(#'+id+')';
function mk(tag,attrs={},text){const e=document.createElementNS(SVGNS,tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,String(v));if(text!==undefined)e.textContent=text;return e;}
function h(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=String(text);return e;}
function pct(v){return Number(v||0).toFixed(2)+'%';}
function num(v){return Number(v||0).toLocaleString();}
const appMode=!!(C&&C.app);
const maxBytes=Number(C&&C.maxBytes)||134217728;

/* ---------- Unified top bar and notices ---------- */
if(D.notice){const banner=$('globalNotice');banner.textContent=String(D.notice);banner.hidden=false;}
const activeName=(C&&C.filename)||D.filename||'';
$('fileBadge').textContent=activeName?String(activeName).slice(0,42):'no active file';
$('scanState').textContent=(D.savings&&Number(D.savings.events)>0)?'complete':'idle';
function applyUpgradeLinks(){
 const url=String((D&&D.upgrade_url)||(C&&C.upgrade_url)||'https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/');
 const label=String((D&&D.upgrade_label)||'Get GateZero Pro ($49) for Unlimited Scans, Full Signatures & Block Rules');
 [$('quickUpgrade'),$('upgradeThreats')].forEach(link=>{
  if(!link)return;
  link.href=url;
  link.textContent=label;
 });
}
applyUpgradeLinks();

/* ---------- Compact left intake ---------- */
$('intakeCard').hidden=!appMode;
if(appMode){
 const input=$('file'),drop=$('drop'),form=$('scanForm'),submit=$('submit'),status=$('status');
 function human(n){n=Number(n)||0;if(n>=1048576)return (n/1048576).toFixed(1)+' MiB';if(n>=1024)return (n/1024).toFixed(1)+' KiB';return n+' B';}
 function inspect(file){
  if(!file)return;
  if(!/\.(log|jsonl|csv)$/i.test(file.name)){status.textContent='Choose a .log, .jsonl, or .csv file.';submit.disabled=true;return;}
  if(file.size>maxBytes){status.textContent='File is '+human(file.size)+'; the local limit is '+human(maxBytes)+'.';submit.disabled=true;try{input.value='';}catch(_e){}return;}
  status.textContent=file.name+' · '+human(file.size)+' ready for local scan';
  submit.disabled=false;
 }
 input.addEventListener('change',()=>inspect(input.files&&input.files[0]));
 ['dragenter','dragover'].forEach(name=>drop.addEventListener(name,ev=>{ev.preventDefault();drop.classList.add('over');}));
 ['dragleave','dragend'].forEach(name=>drop.addEventListener(name,()=>drop.classList.remove('over')));
 drop.addEventListener('drop',ev=>{ev.preventDefault();drop.classList.remove('over');const files=ev.dataTransfer&&ev.dataTransfer.files;if(!files||!files.length)return;try{input.files=files;}catch(_e){}inspect(files[0]);});
 drop.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();input.click();}});
 form.addEventListener('submit',ev=>{
  const file=input.files&&input.files[0];
  if(!file){ev.preventDefault();status.textContent='Choose a .log, .jsonl, or .csv file first.';return;}
  if(file.size>maxBytes){ev.preventDefault();inspect(file);return;}
  status.textContent='Scanning locally. This workspace returns when the run finishes.';
  submit.disabled=true;
 });
}

/* ---------- Four crisp KPI cards and compact summary ---------- */
const sv=D.savings||{},kpi=D.kpi||{};
const kpiBox=$('kpis');kpiBox.textContent='';
[['Offline Filter %',pct(sv.offline_filter_pct),'','handled on-device'],
 ['Auto-Blocked Threats',num(sv.local_auto_block),'blue','crystallized / strict tier'],
 ['Escalated Edge Cases',num(sv.escalated),'amber','analyst queue preview'],
 ['Compute Speed',String(kpi['Infer/event']||'0')+' FLOPs/event','','inference only']].forEach(([label,value,tone,sub])=>{
 const card=h('div','kpi'+' '+tone);card.appendChild(h('b','',value));card.appendChild(h('span','',label+' · '+sub));kpiBox.appendChild(card);
});
const savingsGrid=$('savingsGrid');savingsGrid.textContent='';
[['Total Events',num(sv.events)],['Handled Locally %',pct(sv.offline_filter_pct)],
 ['Escalated %',pct(sv.escalation_pct)],['Estimated API Calls Avoided %',pct(sv.api_cost_saved_pct)]].forEach(([label,value])=>{
 const box=h('div');box.appendChild(h('b','',value));box.appendChild(h('span','',label));savingsGrid.appendChild(box);
});
$('savingsNote').textContent=num(sv.cloud_events_avoided)+' of '+num(sv.events)+' events handled on-device; unresolved cases stay in the in-memory analyst queue preview. No API/cloud call exists and no CSV export is written.';

/* ---------- Detected threats and prevention actions ---------- */
const threats=Array.isArray(D.threats)?D.threats:[];
$('threatCount').textContent=Math.min(5,threats.length)+' threat previews';
const threatTable=$('threats');threatTable.textContent='';
const tHead=h('thead'),tHeadRow=h('tr');
['Attack Pattern / Reason','Source IP','Target URI','Route','Events','Recommended Prevention Action'].forEach(x=>tHeadRow.appendChild(h('th','',x)));
tHead.appendChild(tHeadRow);threatTable.appendChild(tHead);
const tBody=h('tbody');
if(!threats.length){const tr=h('tr'),td=h('td','','No flagged events in this file.');td.colSpan=6;tr.appendChild(td);tBody.appendChild(tr);}
threats.slice(0,5).forEach(t=>{
 const tr=h('tr');
 const pattern=h('td');pattern.textContent=String(t.pattern||'Model Score Anomaly')+' · '+String(t.reason||'');
 pattern.title=String(t.pattern||'')+' · '+String(t.reason||'');
 tr.appendChild(pattern);
 [t.ip||'—',t.uri||'—'].forEach(v=>{const td=h('td','',v);td.title=String(v);tr.appendChild(td);});
 const routeTd=h('td');routeTd.appendChild(h('span','badge '+(t.route==='ESCALATE'?'warn':'info'),String(t.route||'')));tr.appendChild(routeTd);
 tr.appendChild(h('td','',num(t.n)));
 const action=h('td','',String(t.action||''));action.title=String(t.action||'');tr.appendChild(action);
 tBody.appendChild(tr);
});
threatTable.appendChild(tBody);

/* ---------- Collapsible benchmark and architecture evidence ---------- */
const bench=$('bench');bench.textContent='';
const benchHead=h('thead'),benchHeadRow=h('tr');
['Model','F1@0.5','Recall@≤1%FPR','Test FPR','Zero-day adapt','Infer FLOPs/event','Total FLOPs/event'].forEach(x=>benchHeadRow.appendChild(h('th','',x)));
benchHead.appendChild(benchHeadRow);bench.appendChild(benchHead);
const benchBody=h('tbody');
(D.bench||[]).forEach(r=>{const tr=h('tr');[r.model,Number(r.f1).toFixed(3),Number(r.recall).toFixed(3),Number(r.fpr).toFixed(4),Number(r.adapt).toFixed(0),Number(r.infer).toFixed(0),Number(r.total).toFixed(0)].forEach(v=>tr.appendChild(h('td','',v)));benchBody.appendChild(tr);});
bench.appendChild(benchBody);
const unseenSet=new Set(D.unseen||[]);
const fam=$('fam');fam.textContent='';
const famHead=h('thead'),famHeadRow=h('tr');
['Family','Events','Attacks','Alerts','Recall','Status'].forEach(x=>famHeadRow.appendChild(h('th','',x)));
famHead.appendChild(famHeadRow);fam.appendChild(famHead);
const famBody=h('tbody');
Object.entries(D.breakdown||{}).forEach(([k,v])=>{
 const rec=Number(v.recall||0),blind=unseenSet.has(k)&&rec<0.5,tr=h('tr');
 [k,v.n,v.attacks,v.alerts,rec.toFixed(3)].forEach(x=>tr.appendChild(h('td','',x)));
 const td=h('td');td.appendChild(h('span','badge '+(blind?'warn':unseenSet.has(k)?'info':'ok'),blind?'blind spot':unseenSet.has(k)?'zero-day (new)':'seen'));tr.appendChild(td);famBody.appendChild(tr);
});
fam.appendChild(famBody);
$('unseen').textContent='Zero-day (new) families in test stream: '+(D.unseen||[]).join(', ');

/* ---------- Radial signature graph ---------- */
const net=$('net'),nodes=(D.nodes||[]).map(n=>({...n})),edges=D.edges||[];
const GW=680,GH=420,byId=new Map(nodes.map(n=>[n.id,n]));
const defsG=mk('defs');
const softFilter=mk('filter',{id:'softGlow',x:'-70%',y:'-70%',width:'240%',height:'240%'});
softFilter.appendChild(mk('feGaussianBlur',{stdDeviation:'4',result:'b'}));
const softMerge=mk('feMerge');softMerge.appendChild(mk('feMergeNode',{in:'b'}));softMerge.appendChild(mk('feMergeNode',{in:'SourceGraphic'}));softFilter.appendChild(softMerge);defsG.appendChild(softFilter);
net.appendChild(defsG);
const root=mk('g',{id:'graphRoot'}),edgeLayer=mk('g',{class:'edges'}),nodeLayer=mk('g',{class:'nodes'});
root.appendChild(edgeLayer);root.appendChild(nodeLayer);net.appendChild(root);
function radialLayout(){const br=nodes.filter(n=>n.type==='brick'),ci=nodes.filter(n=>n.type==='circuit');ci.forEach((n,i)=>{const a=-Math.PI/2+i*2*Math.PI/Math.max(1,ci.length);n.tx=GW/2+Math.cos(a)*112;n.ty=GH/2+Math.sin(a)*108;});br.forEach((n,i)=>{const a=-Math.PI/2+i*2*Math.PI/Math.max(1,br.length)+0.18;n.tx=GW/2+Math.cos(a)*236;n.ty=GH/2+Math.sin(a)*178;});nodes.forEach(n=>{n.x=n.tx;n.y=n.ty;n.vx=0;n.vy=0;});for(let k=0;k<44;k++){nodes.forEach(n=>{n.vx+=(n.tx-n.x)*0.024;n.vy+=(n.ty-n.y)*0.024;});for(let i=0;i<nodes.length;i++)for(let j=i+1;j<nodes.length;j++){const a=nodes[i],b=nodes[j],dx=b.x-a.x,dy=b.y-a.y,d=Math.max(1,Math.hypot(dx,dy));if(d<78){const f=(78-d)/78*0.55;a.vx-=dx/d*f;a.vy-=dy/d*f;b.vx+=dx/d*f;b.vy+=dy/d*f;}}edges.forEach(e=>{const a=byId.get(e.source),b=byId.get(e.target);if(!a||!b)return;const dx=b.x-a.x,dy=b.y-a.y,d=Math.max(1,Math.hypot(dx,dy)),f=(d-165)*0.004;a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f;});nodes.forEach(n=>{n.x=Math.max(42,Math.min(GW-42,n.x+n.vx));n.y=Math.max(26,Math.min(GH-26,n.y+n.vy));});}}
radialLayout();
function nodeColor(n){if(n.type==='circuit')return n.active?'#7aa2ff':'#3c4d70';if(!n.active)return '#46536c';if(n.score>0.62&&Number(D.surprise||0)>0.12)return '#ffb454';return '#2ee6a8';}
function nodeRadius(n){const a=Math.max(0,Number(n.activation)||0);return (n.type==='circuit'?9:6)+Math.min(11,Math.log1p(a)*2.1);}
function curve(a,b,i){const dx=b.x-a.x,dy=b.y-a.y,d=Math.max(1,Math.hypot(dx,dy)),bend=(i%2?1:-1)*Math.min(42,d*0.22),cx=(a.x+b.x)/2-dy/d*bend,cy=(a.y+b.y)/2+dx/d*bend;return `M${a.x.toFixed(1)} ${a.y.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`;}
const edgeRefs=[];
edges.forEach((e,i)=>{const a=byId.get(e.source),b=byId.get(e.target);if(!a||!b)return;const p=mk('path',{class:'wire',d:curve(a,b,i),stroke:a.active&&b.active?'#3d7892':'#24334d','stroke-width':a.active&&b.active?1.9:1.1,opacity:a.active&&b.active?0.9:0.5});p.setAttribute('filter',fu('softGlow'));edgeLayer.appendChild(p);edgeRefs.push({e,a,b,el:p});});
const nodeRefs=[];
nodes.forEach(n=>{const g=mk('g',{class:'node',tabindex:'0',role:'button','aria-label':n.label}),c=mk('circle',{cx:n.x,cy:n.y,r:nodeRadius(n),fill:nodeColor(n)});c.setAttribute('filter',fu('softGlow'));g.appendChild(c);const anchor=n.x>GW*0.62?'end':'start',tx=n.x+(anchor==='end'? -nodeRadius(n)-7:nodeRadius(n)+7);g.appendChild(mk('text',{x:tx,y:n.y+4,'text-anchor':anchor},n.label));g.addEventListener('click',ev=>{ev.stopPropagation();selectNode(n.id);});g.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();selectNode(n.id);}});nodeLayer.appendChild(g);nodeRefs.push({n,el:g,c});});
const inspector=$('inspector');
function selectNode(id){const connected=new Set([id]);edgeRefs.forEach(r=>{const hit=r.e.source===id||r.e.target===id;r.el.classList.toggle('lit',hit);r.el.classList.toggle('dim',!hit);if(hit){connected.add(r.e.source);connected.add(r.e.target);}});nodeRefs.forEach(r=>{r.el.classList.toggle('selected',r.n.id===id);r.el.classList.toggle('dim',!connected.has(r.n.id));});const n=byId.get(id);if(!n)return;inspector.textContent='';const head=h('div','insp-head'),titleBox=h('div');titleBox.appendChild(h('b','',n.label));titleBox.appendChild(h('span','',`${n.type==='circuit'?'composed circuit':'feature brick'} · conf ${Number(n.conf).toFixed(3)}`));const close=document.createElement('button');close.type='button';close.className='insp-close';close.textContent='×';close.setAttribute('aria-label','Close inspector');close.addEventListener('click',()=>clearSelection());head.appendChild(titleBox);head.appendChild(close);inspector.appendChild(head);const params=h('div','params');(n.params||[]).forEach(([key,value])=>{const row=h('div');row.appendChild(h('span','',key));row.appendChild(h('b','',value));params.appendChild(row);});inspector.appendChild(params);inspector.appendChild(h('div','insp-stat',`activations: ${Number(n.activation)||0}`));const chips=h('div','chips');if(n.caught&&n.caught.length){n.caught.forEach(c=>{const chip=h('span','chip',c.family);if(c.n)chip.appendChild(h('em','',` ${c.n}`));chips.appendChild(chip);});}else{chips.appendChild(h('span','chip','none recorded'));}inspector.appendChild(chips);inspector.hidden=false;}
function clearSelection(){inspector.hidden=true;edgeRefs.forEach(r=>r.el.classList.remove('lit','dim'));nodeRefs.forEach(r=>r.el.classList.remove('selected','dim'));}
net.addEventListener('click',()=>clearSelection());
let view={k:1,tx:0,ty:0},drag=false,last=null;
function applyView(){root.setAttribute('transform',`translate(${view.tx} ${view.ty}) scale(${view.k})`);}
$('resetView').addEventListener('click',()=>{view={k:1,tx:0,ty:0};applyView();});
net.addEventListener('wheel',e=>{e.preventDefault();const r=net.getBoundingClientRect(),mx=(e.clientX-r.left)*GW/r.width,my=(e.clientY-r.top)*GH/r.height,next=Math.max(0.6,Math.min(2.6,view.k*(e.deltaY<0?1.1:0.9)));view.tx=mx-(mx-view.tx)*(next/view.k);view.ty=my-(my-view.ty)*(next/view.k);view.k=next;applyView();},{passive:false});
net.addEventListener('pointerdown',e=>{if(e.target.closest('.node'))return;drag=true;last={x:e.clientX,y:e.clientY};net.classList.add('dragging');if(net.setPointerCapture)net.setPointerCapture(e.pointerId);});
net.addEventListener('pointermove',e=>{if(!drag||!last)return;const r=net.getBoundingClientRect();view.tx+=(e.clientX-last.x)*GW/r.width;view.ty+=(e.clientY-last.y)*GH/r.height;last={x:e.clientX,y:e.clientY};applyView();});
net.addEventListener('pointerup',e=>{drag=false;last=null;net.classList.remove('dragging');if(net.releasePointerCapture)try{net.releasePointerCapture(e.pointerId);}catch(_e){}});
$('graphNote').textContent=nodes.filter(n=>n.active).length+' / '+nodes.length+' active at final window | surprise '+Number(D.surprise||0).toFixed(3);

/* ---------- 300-event window timeline ---------- */
const S=Object.assign({n:0,seq:[],score:[],surprise:[],alert:[],y:[],family:[],families:[],routed:[],micro:[],route:[]},D.series||{});
const WIN=300,TW=1000,TH=300,pad=10,W=TW-2*pad,H=TH-2*pad;
const tl=$('tl'),tdefs=mk('defs');
const grad=mk('linearGradient',{id:'riskFill',x1:'0',y1:'0',x2:'0',y2:'1'});grad.appendChild(mk('stop',{offset:'0%','stop-color':'#2ee6a8','stop-opacity':'.42'}));grad.appendChild(mk('stop',{offset:'100%','stop-color':'#2ee6a8','stop-opacity':'0'}));tdefs.appendChild(grad);
const lineFilter=mk('filter',{id:'lineGlow',x:'-20%',y:'-40%',width:'140%',height:'180%'});lineFilter.appendChild(mk('feGaussianBlur',{stdDeviation:'3',result:'b'}));const lineMerge=mk('feMerge');lineMerge.appendChild(mk('feMergeNode',{in:'b'}));lineMerge.appendChild(mk('feMergeNode',{in:'SourceGraphic'}));lineFilter.appendChild(lineMerge);tdefs.appendChild(lineFilter);tl.appendChild(tdefs);
const grid=mk('g'),riskFill=mk('path',{fill:fu('riskFill'),stroke:'none'}),riskLine=mk('path',{class:'wire',stroke:'#2ee6a8','stroke-width':2.2}),surLine=mk('path',{class:'wire',stroke:'#7aa2ff','stroke-width':1.4,opacity:.9}),thrLine=mk('line',{class:'thr-line'}),selLine=mk('line',{class:'sel-line'}),alertLayer=mk('g');
for(let i=0;i<=4;i++){const gy=pad+i*H/4;grid.appendChild(mk('line',{class:'grid',x1:pad,y1:gy,x2:TW-pad,y2:gy}));}
riskLine.setAttribute('filter',fu('lineGlow'));surLine.setAttribute('filter',fu('lineGlow'));
tl.appendChild(grid);tl.appendChild(riskFill);tl.appendChild(riskLine);tl.appendChild(surLine);tl.appendChild(thrLine);tl.appendChild(selLine);tl.appendChild(alertLayer);
const hit=mk('rect',{x:pad,y:pad,width:W,height:H,fill:'transparent',style:'pointer-events:all'});tl.appendChild(hit);
let start=0,mode='review',selectedEvent=0,pinned=false,lastJump=null;
const threshReview=Number(D.threshold||0.5),threshStrict=Number(D.threshold_strict||threshReview);
function activeThreshold(){return mode==='block'?threshStrict:threshReview;}
function clamp(v,a,b){return Math.max(a,Math.min(b,v));}
function smoothPath(p){if(p.length<2)return '';let d=`M${p[0][0].toFixed(1)} ${p[0][1].toFixed(1)}`;for(let i=0;i<p.length-1;i++){const p0=p[i-1]||p[i],p1=p[i],p2=p[i+1],p3=p[i+2]||p2,c1x=p1[0]+(p2[0]-p0[0])/6,c1y=p1[1]+(p2[1]-p0[1])/6,c2x=p2[0]-(p3[0]-p1[0])/6,c2y=p2[1]-(p3[1]-p1[1])/6;d+=` C${c1x.toFixed(1)} ${c1y.toFixed(1)} ${c2x.toFixed(1)} ${c2y.toFixed(1)} ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;}return d;}
const slider=$('windowStart');slider.max=String(Math.max(0,S.n-WIN));
function familyAt(i){const ix=S.family&&S.family[i];return S.families&&S.families[ix]||'?';}
function renderTimeline(){const end=Math.min(S.n,start+WIN),len=end-start,ty=pad+H-activeThreshold()*H*0.85;thrLine.setAttribute('x1',pad);thrLine.setAttribute('x2',TW-pad);thrLine.setAttribute('y1',ty);thrLine.setAttribute('y2',ty);const rp=[],sp=[];alertLayer.textContent='';for(let j=0;j<len;j++){const i=start+j,x=pad+j*(W/Math.max(1,WIN-1)),sc=clamp(Number(S.score[i]||0),0,1),su=clamp(Number(S.surprise[i]||0),0,1),y=pad+H-sc*H*0.85;rp.push([x,y]);sp.push([x,pad+H-su*H*0.45]);if(sc>=activeThreshold()){const c=mk('circle',{cx:x,cy:y,r:2.1,fill:'#ff5c7a',opacity:.95});c.setAttribute('filter',fu('lineGlow'));alertLayer.appendChild(c);}}const rd=smoothPath(rp);riskLine.setAttribute('d',rd);riskFill.setAttribute('d',rp.length?rd+` L${rp[rp.length-1][0].toFixed(1)} ${pad+H} L${rp[0][0].toFixed(1)} ${pad+H} Z`:'');surLine.setAttribute('d',smoothPath(sp));slider.value=String(start);$('windowLabel').textContent=`events ${start+1}–${end} of ${S.n.toLocaleString()} · 300-event window`;$('threshLabel').textContent=mode==='block'?`threshold ${threshStrict.toFixed(3)} · train-normal FPR ${Number(D.threshold_strict_train_fpr||0.005).toFixed(4)}`:`threshold ${threshReview.toFixed(3)} · review gate`;$('modeNote').textContent=mode==='block'?'Auto-Block view uses a separate 0.5% FPR gate derived only from normal warm-up traffic. Audit mode only — no metric or model change.':'Alert/Review view uses the released train-calibrated 1% FPR gate. Benchmark metrics are unchanged.';if(!pinned)selectedEvent=clamp(start+Math.floor(Math.min(WIN,len)/2),0,Math.max(0,S.n-1));updateSelectionLine();renderArchitecture();updateSpikeLabel();}
function updateSelectionLine(){const j=selectedEvent-start;if(j<0||j>=WIN||S.n===0){selLine.setAttribute('opacity','0');$('selectedBadge').textContent='no event selected';return;}const x=pad+j*(W/Math.max(1,WIN-1));selLine.setAttribute('x1',x);selLine.setAttribute('x2',x);selLine.setAttribute('y1',pad);selLine.setAttribute('y2',pad+H);selLine.setAttribute('opacity','1');$('selectedBadge').textContent=`selected seq ${S.seq[selectedEvent]||selectedEvent+1}`;}
function setStart(v){start=clamp(Math.round(v),0,Math.max(0,S.n-WIN));pinned=false;renderTimeline();}
slider.addEventListener('input',e=>{lastJump=null;setStart(Number(e.target.value));});
$('prevWin').addEventListener('click',()=>{lastJump=null;setStart(start-WIN);});
$('nextWin').addEventListener('click',()=>{lastJump=null;setStart(start+WIN);});
function spikes(){
 const out=new Set(),famSet=new Set(D.unseen||[]),gate=activeThreshold();
 const labeled=Array.from(S.y||[]).some(Boolean);
 if(labeled){
  famSet.forEach(fam=>{let first=-1,confirm=-1;for(let i=0;i<S.n;i++){if(!S.y[i]||familyAt(i)!==fam)continue;if(first<0)first=i;if(confirm<0&&Number(S.score[i])>=gate)confirm=i;}if(first>=0)out.add(confirm>=0?confirm:first);});
  for(let i=0;i<S.n;i++){const alert=Number(S.score[i])>=gate;if(S.y[i]&&(famSet.has(familyAt(i))&&Number(S.surprise[i])>0.22||alert&&Number(S.surprise[i])>0.18)){const prev=[...out].filter(x=>x<i).pop();if(prev===undefined||i-prev>80)out.add(i);}}
 }else{
  /* Unlabelled web logs have no ground-truth y; use the active gate so
     review and auto-block modes expose their own visible spike counts. */
  for(let i=0;i<S.n;i++)if(Number(S.score[i])>=gate)out.add(i);
 }
 return [...out].sort((a,b)=>a-b);
}
function updateSpikeLabel(){const end=Math.min(S.n,start+WIN),visible=spikes().filter(i=>i>=start&&i<end);$('nextSpike').textContent=`Jump to Next Spike (${visible.length})`;}
$('nextSpike').addEventListener('click',()=>{const list=spikes();if(!list.length)return;const anchor=lastJump===null?start-1:lastJump;const next=list.find(i=>i>anchor)??list[0];setStart(Math.max(0,next-Math.floor(WIN/2)));lastJump=next;selectedEvent=next;pinned=true;updateSelectionLine();renderArchitecture();});
function setMode(m){mode=m;lastJump=null;$('modeReview').classList.toggle('active',m==='review');$('modeBlock').classList.toggle('active',m==='block');renderTimeline();}
$('modeReview').addEventListener('click',()=>setMode('review'));
$('modeBlock').addEventListener('click',()=>setMode('block'));
hit.addEventListener('mousemove',e=>{if(S.n===0)return;const r=tl.getBoundingClientRect(),x=(e.clientX-r.left)*TW/r.width,j=clamp(Math.round((x-pad)/(W/Math.max(1,WIN-1))),0,Math.min(WIN-1,S.n-start-1)),i=start+j;if(!pinned){selectedEvent=i;updateSelectionLine();renderArchitecture();}const alert=Number(S.score[i])>=activeThreshold();$('hover').textContent=`seq ${S.seq[i]} | ${familyAt(i)} | label ${S.y[i]?'attack':'normal'} | risk ${Number(S.score[i]).toFixed(3)} | surprise ${Number(S.surprise[i]).toFixed(3)} | route ${['PASS','BLOCK','ESCALATE'][Number(S.route&&S.route[i]||0)]||'PASS'} | ${alert?'ALERT':'pass'}`;});
hit.addEventListener('click',e=>{if(S.n===0)return;const r=tl.getBoundingClientRect(),x=(e.clientX-r.left)*TW/r.width,j=clamp(Math.round((x-pad)/(W/Math.max(1,WIN-1))),0,Math.min(WIN-1,S.n-start-1));selectedEvent=start+j;pinned=true;updateSelectionLine();renderArchitecture();});

/* ---------- Architecture map ---------- */
const stepMeta=[['Event','normalised event vector','seq '+(S.seq[0]||0)],['Linear Base','sparse weighted score','w·x + b'],['Surprise Gate','prediction-miss EMA','surprise'],['Swarm Router','active brick fan-out','bricks'],['C0–C3 Micro-Circuits','composed logic gates','circuits'],['Wake / Sleep Consolidation','family memory + respawn','update']];
const archFlow=$('archFlow');archFlow.textContent='';
stepMeta.forEach((m,i)=>{const step=h('div','step');step.dataset.step=String(i);step.appendChild(h('small','',`0${i+1}`));step.appendChild(h('b','',m[0]));const detail=h('em','',m[2]);detail.dataset.detail=String(i);step.appendChild(detail);step.appendChild(h('span','',m[1]));archFlow.appendChild(step);if(i<stepMeta.length-1){const arrow=h('div','arrow','→');arrow.dataset.arrow=String(i);archFlow.appendChild(arrow);}});
function renderArchitecture(){if(S.n===0)return;const i=clamp(selectedEvent,0,S.n-1),su=Number(S.surprise[i]||0),rt=Number(S.routed[i]||0),mc=Number(S.micro[i]||0),attack=Number(S.y[i]||0),flags=[true,true,su>=0.12,rt>0,mc>0,attack===1||su>=0.45],details=[`seq ${S.seq[i]}`,`risk ${Number(S.score[i]).toFixed(3)}`,`surprise ${su.toFixed(3)}`,`${rt} bricks routed`,`${mc} circuits fired`,attack?'attack observed':'normal / sleep'];flags.forEach((on,idx)=>{const el=document.querySelector(`[data-step="${idx}"]`);if(el){el.classList.toggle('active',on);el.classList.toggle('hot',on&&idx>=2);el.querySelector(`[data-detail="${idx}"]`).textContent=details[idx];}});document.querySelectorAll('[data-arrow]').forEach(a=>{const idx=Number(a.dataset.arrow);a.classList.toggle('active',flags[idx]&&flags[idx+1]);});}
renderTimeline();
</script></body></html>"""


def _json_for_script(payload: object) -> str:
    """Escape every HTML/JS-sensitive character before embedding JSON."""
    return (json.dumps(payload, separators=(",", ":"))
            .replace("&", "\\u0026")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


def render_workspace(payload: dict | None = None,
                     app_context: dict | None = None) -> str:
    """Render the one workspace used by both the launcher and saved reports."""
    data = payload if isinstance(payload, dict) else {}
    title = html.escape(str(data.get("title") or "Cyber Shield — Compositional I*"))
    csp = CSP_APP if isinstance(app_context, dict) and app_context.get("app") \
        else CSP_OFFLINE
    return (HTML.replace("__CSP__", csp)
            .replace("__TITLE__", title)
            .replace("__DATA__", _json_for_script(data))
            .replace("__CONTEXT__", _json_for_script(app_context)))


def build_dashboard(path: Path, payload: dict,
                    app_context: dict | None = None) -> None:
    """Write a CSP-locked, self-contained dashboard to a package-safe path."""
    target = _check_output_file(path, "dashboard")
    document = render_workspace(payload, app_context)
    for token in ("__CSP__", "__TITLE__", "__DATA__", "__CONTEXT__"):
        assert token not in document, f"dashboard placeholder was not replaced: {token}"
    assert "<script src=" not in document and "<link " not in document, (
        "dashboard must stay 100% self-contained/offline")
    assert "fetch(" not in document, "dashboard must make no network request"
    assert "url(" not in document, "dashboard must not reference external URL resources"
    assert ".innerHTML" not in document, "dashboard must not use innerHTML with data"
    assert "default-src 'none'" in document and "connect-src 'none'" in document, (
        "dashboard must embed a strict offline CSP")
    target.write_text(document, encoding="utf-8")
