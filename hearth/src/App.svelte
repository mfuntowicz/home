<script>
  import Dashboard from './lib/dashboard/Dashboard.svelte'
  let {session, now} = $props()
</script>

<div class="villa">
  <Dashboard {session} {now} />
</div>

<style>
  :global(.villa){
    --navy:#0b132b;--indigo:#1c2541;--slate:#3a506b;--ice:#a6d4ff;
    --base:light-dark(#eef4fd,#0b132b);--paper:light-dark(#fff,#1c2541);
    --ink:light-dark(#101c37,#f0f6ff);--sub:light-dark(#49617d,#b3c5e1);
    --blue:light-dark(#2755a2,#b6d6ff);--soft:light-dark(#e2eeff,#30466a);
    --line:light-dark(#dce7f5,#344562);--tint:light-dark(#f2f6fd,#253353);
    color-scheme:light dark;container:dashboard / inline-size;font:15px/1.35 "Segoe UI Variable","Segoe UI",system-ui,sans-serif;
    color:var(--ink);background:var(--base);padding:clamp(10px,2.1%,26px);border-radius:24px;
    margin:auto;max-width:1320px;font-variant-numeric:tabular-nums
  }
  :global(.villa,.villa *){box-sizing:border-box}
  :global(.villa :is(section,header,aside,footer,button,label,h2,p,form)){font:inherit;margin:0;padding:0;border:none;background:none;color:inherit}
  :global(.villa button,.villa select){line-height:1.2;font-family:inherit;font-weight:550;font-size:14px;cursor:pointer;min-height:40px;border-radius:11px;display:inline-flex;align-items:center;justify-content:center;gap:6px;color:inherit}
  :global(.villa button){transition:background .16s,color .16s}
  :global(.villa button:hover){box-shadow:inset 0 0 0 2px #80abff75}
  :global(.villa :is(button,input,select,a):focus-visible){outline:3px solid #6396ef;outline-offset:2px}
  :global(.villa .sr-only){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  :global(.villa button:disabled){opacity:.45;cursor:default}
  :global(.villa svg){width:18px;height:18px;stroke-width:1.75;flex:none}
  :global(.villa :is(strong,b)){font-weight:600}
  :global(.villa h2){font-size:16px;font-weight:620;letter-spacing:-.02em}
  :global(.villa small){font-size:13px;font-weight:450;color:var(--sub);letter-spacing:normal}
  :global(.villa :is(.mast,.row,.bar)){display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px}
  :global(.villa :is(.mast strong,.status,.status span,h2,.statname,.levels,.tabs,.tools,.roomstats,.lighting,.step,.modes,.task,.event,.notice,form)){display:flex;align-items:center;gap:8px}
  :global(.villa .mast){padding:0 3px 17px}
  :global(.mast strong){font-size:23px;letter-spacing:-.055em}
  :global(.mast strong svg){width:27px;height:27px;color:var(--blue)}
  :global(.mast strong span){font-size:16px;font-weight:450;letter-spacing:normal;padding-left:13px;margin-left:5px;border-left:1px solid var(--line);color:var(--sub)}
  :global(.villa .status){color:var(--sub);gap:17px;font-size:14px}
  :global(.status span svg,.side h2 svg){color:var(--blue)}
  :global(.villa .layout){display:grid;grid-template-columns:minmax(0,1fr) clamp(265px,30%,335px);gap:14px}
  :global(.villa .surface){border-radius:20px;min-width:0;background:var(--paper);box-shadow:0 2px 6px #0b132b06}
  :global(.energyBlock){display:grid;grid-template-columns:minmax(0,1fr) clamp(145px,17cqw,208px);gap:12px;min-width:0}
  :global(.villa .energy){background:var(--indigo);color:#f4f8ff;padding:16px 18px;display:grid;align-content:center;min-width:0}
  :global(.energy small){color:#c3d4ef;white-space:nowrap}
  :global(.energy h2 svg){color:var(--ice)}
  :global(.plot){display:grid;grid-template-columns:30px minmax(0,1fr);gap:8px;margin-top:19px}
  :global(.axis){position:relative;font-size:12px;color:#c3d4ef}
  :global(.axis span){position:absolute;right:0;transform:translateY(-50%)}
  :global(.axis span:nth-child(1)){top:0}
  :global(.axis span:nth-child(2)){top:33.333%}
  :global(.axis span:nth-child(3)){top:66.667%;color:white}
  :global(.axis span:nth-child(4)){top:100%}
  :global(:where(.villa) .bins){position:relative;display:grid;grid-template-columns:repeat(var(--intervals),minmax(0,1fr));height:135px;background:repeating-linear-gradient(0deg,#3a506b 0 1px,transparent 1px 33.33333%);box-shadow:inset 0 1px #3a506b}
  :global(.bins::after){content:"";position:absolute;top:66.66667%;height:1px;left:0;right:0;background:#d3dff7;pointer-events:none}
  :global(.villa .bins button){min-width:0;width:100%;height:100%;position:relative;display:block;border-radius:5px}
  :global(.bins button[aria-pressed=true]){background:#ffffff19;box-shadow:inset 0 0 0 1px #dceaff66}
  :global(.bins button span){width:63%;max-width:22px;position:absolute;left:50%;transform:translateX(-50%);background:var(--series);bottom:33.33333%}
  :global(.bins .c1,.bins .c0){border-radius:3px 3px 0 0}
  :global(.bins button span.c2){top:66.66667%;bottom:auto;border-radius:0 0 3px 3px}
  :global(.ticks){margin:8px 0 0 38px;display:flex;justify-content:space-between;color:#bbcee9;font-size:12px}
  :global(.labels){display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;margin-top:10px}
  :global(.tag){font-size:13px;color:#dce7ff;white-space:nowrap}
  :global(.tag::before){content:"";display:inline-block;width:8px;height:8px;margin-right:5px;border-radius:2px;background:var(--series)}
  :global(.tag b){color:var(--series);margin-left:2px}
  :global(.villa .energy .intervalPicker){display:none}
  :global(.c0){--series:#94c9ff;--accent:light-dark(#245dac,#a4ceff);--chip:light-dark(#e1efff,#2f4668)}
  :global(.c1){--series:#ffcf88;--accent:light-dark(#9a560b,#ffd49a);--chip:light-dark(#fff1d9,#493b32)}
  :global(.c2){--series:#c4aeff;--accent:light-dark(#7250ad,#d1bcff);--chip:light-dark(#eee7ff,#3c3763)}
  :global(.cards){display:grid;gap:8px;grid-template-rows:repeat(3,1fr)}
  :global(.villa .stat){display:grid;align-content:center;gap:2px;padding:8px 14px;border-radius:16px}
  :global(.statname){font-size:13px;color:var(--sub)}
  :global(.statname svg){width:18px;height:18px;color:var(--accent)}
  :global(.stat strong){font-size:clamp(21px,2.1cqw,26px);letter-spacing:-.04em;white-space:nowrap}
  :global(.stat strong small){font-size:12px}
  :global(.villa .timecard){display:grid;align-content:center;gap:12px;background:linear-gradient(145deg,var(--paper),var(--soft));padding:15px}
  :global(.timeRow){display:flex;align-items:center;justify-content:space-between;gap:12px;padding:0 6px}
  :global(.clocktext){display:grid;min-width:0;justify-items:start;gap:3px;color:var(--sub);font-size:14px}
  :global(.forecast){border-top:1px solid color-mix(in srgb,var(--sub) 22%,transparent);padding-top:10px}
  :global(.forecast h2){font-size:14px}
  :global(.daystrip){display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:2px;margin:6px 0 8px}
  :global(.villa .daystrip button){display:grid;justify-items:center;align-content:center;gap:3px;padding:5px 0;font-size:12px;color:var(--sub)}
  :global(.daystrip button b){font-size:14px;color:var(--ink)}
  :global(.daystrip button small){font-size:12px}
  :global(.daystrip button svg){width:20px;height:20px;color:var(--blue)}
  :global(.daystrip button.sunny svg){color:light-dark(#a85a08,#ffcf88)}
  :global(.daystrip button[aria-pressed=true]){color:var(--blue);background:light-dark(#cfE4ff,#365681);box-shadow:inset 0 0 0 1px #80abff44}
  :global(.weatherDetail,.weatherDetail span){display:flex;align-items:center;gap:4px}
  :global(.weatherDetail){flex-wrap:wrap;justify-content:space-between;color:var(--sub);font-size:12px}
  :global(.weatherDetail span:first-child){font-weight:550;color:var(--ink)}
  :global(.weatherDetail svg){width:14px;height:14px;color:var(--blue)}
  :global(.clocktext time){font-weight:550;font-size:clamp(33px,3.8cqw,46px);line-height:1.04;letter-spacing:-.06em;color:var(--ink)}
  :global(.clocktext small){font-size:12px;text-transform:uppercase;letter-spacing:.13em;color:var(--blue);overflow-wrap:anywhere}
  :global(.dial){position:relative;flex:none;width:clamp(72px,7cqw,86px);aspect-ratio:1;border-radius:50%;background:var(--indigo);box-shadow:0 6px 16px #0b132b20}
  :global(.dial::before,.dial::after){position:absolute;content:"";border-radius:50%}
  :global(.dial::before){inset:7px;background:repeating-conic-gradient(from -1.2deg,#b7d5ff 0 2.4deg,transparent 2.4deg 30deg);mask:radial-gradient(circle,transparent 59%,#000 60%)}
  :global(.dial::after){inset:46%;background:#ffcf88}
  :global(.dial i){position:absolute;left:calc(50% - 1.5px);bottom:50%;width:3px;border-radius:4px;transform-origin:50% 100%}
  :global(.dial .short){height:24%;background:#fff}
  :global(.dial .long){height:35%;background:var(--ice)}
  :global(.villa .house){display:flex;flex-direction:column;overflow:hidden}
  :global(.villa .bar){padding:12px 14px}
  :global(.villa :is(.levels,.tabs,.modes)){gap:2px}
  :global(.villa :is(.levels,.tabs,.modes) button){padding:0 10px;color:var(--sub)}
  :global(.villa :is(.levels,.tabs,.modes,.presets) button[aria-pressed=true],.villa .light[aria-pressed=true]){background:var(--soft);color:var(--blue)}
  :global(.villa .tabs){background:var(--tint);padding:3px;border-radius:12px}
  :global(.villa .tabs button){min-height:34px}
  :global(.villa .tabs button[aria-pressed=true]){background:var(--indigo);color:#e4f1ff}
  :global(.villa .stage){display:grid;place-items:center;flex:1;position:relative;isolation:isolate;padding-bottom:50px;color:#f5f8ff;background:radial-gradient(ellipse at 50% 40%,var(--slate),var(--indigo) 64%,var(--navy))}
  :global(.stage::before){content:"";position:absolute;inset:0;z-index:-1;background-image:radial-gradient(#a6cdff2b 1px,transparent 1px);background-size:21px 21px}
  :global(.villa .model){--ratio:1.23;position:relative;overflow:clip;width:min(100%,652px);aspect-ratio:var(--ratio)}
  :global(.villa canvas){position:absolute;inset:0;width:100%;height:100%;filter:drop-shadow(0 14px 13px #05091e80)}
  :global(.orbit){touch-action:pan-y;cursor:grab}
  :global(.orbit:active){cursor:grabbing}
  :global(.villa .pin){position:absolute;transform:translate(-50%,-50%);z-index:1;min-width:44px;min-height:44px;border-radius:24px}
  :global(.pin::before){content:"";position:absolute;left:50%;top:50%;transform-origin:0 0;transform:rotate(var(--ang));width:var(--len);height:1.5px;background:white;z-index:-1;pointer-events:none}
  :global(.pin span){display:flex;align-items:center;gap:3px;justify-content:center;min-width:43px;white-space:nowrap;font-size:12px;padding:6px 7px;background:#0b132bf5;border-radius:20px;box-shadow:0 3px 8px #0005;border:1px solid #ffffff65;color:#f0f6ff}
  :global(.pin svg){width:14px;height:14px}
  :global(.pin[aria-pressed=true] span){box-shadow:0 0 0 3px #98ccff73,0 3px 8px #0005;border-color:#eaf6ff}
  :global(.pin[data-live=yes] span,.pin[data-tool="0"][aria-pressed=true] span,.pin[data-tool="4"][aria-pressed=true] span){background:#b4d9ff;color:#0b132b}
  :global(.pin[data-tool="1"][data-live=yes] span){background:#ffde9e}
  :global(.pin[data-tool="2"][data-live=yes] span){background:#ffbeac}
  :global(.villa .rotate){position:absolute;bottom:9px;left:10px;background:#0b132bd9;border-radius:12px;display:flex}
  :global(.villa .rotate button){width:40px}
  :global(.villa .tools){background:var(--navy);color:#c1d5ed;justify-content:center;flex-wrap:wrap;padding:9px 5px;gap:3px}
  :global(.villa .tools button){padding:0 11px;font-size:13px}
  :global(.tools button[aria-pressed=true]){color:#0b132b;background:#b9daff}
  :global(.villa .controls){padding:13px 18px 17px}
  :global(.picker){position:relative}
  :global(.picker::after){content:"";position:absolute;right:13px;top:15px;width:7px;height:7px;transform:rotate(45deg);border-right:2px solid;border-bottom:2px solid;pointer-events:none}
  :global(.villa select){appearance:none;padding:0 32px 0 12px;border:0;background:var(--tint);min-height:40px;font-size:16px}
  :global(.roomstats,.lighting,.solar){font-size:14px;color:var(--sub)}
  :global(.villa .roomstats){flex-wrap:wrap}
  :global(.villa .controls .unavailable){overflow-wrap:anywhere}
  :global(.adjust){display:grid;grid-template-columns:repeat(auto-fit,minmax(min(204px,100%),1fr));gap:7px 24px;margin-top:9px}
  :global(.lighting){min-width:0}
  :global(.lighting b){text-align:right;min-width:38px;font-size:13px}
  :global(.lighting input){width:50px;min-width:18px;flex:1;height:30px;margin:0;accent-color:light-dark(#578fe4,#a6cdff);cursor:pointer}
  :global(.villa .light,.villa .step button){min-height:40px;min-width:40px;padding:0 9px;background:var(--tint)}
  :global(.villa .climate,.villa .solar){margin-top:11px;padding-top:11px;border-top:1px solid var(--line)}
  :global(.step strong){font-size:16px;text-align:center;min-width:54px}
  :global(.villa .modes button:nth-child(2)[aria-pressed=true]){color:light-dark(#983f23,#ffcfbf);background:light-dark(#ffe8e0,#553b42)}
  :global(.villa .side){padding:18px;display:flex;flex-direction:column;gap:14px}
  :global(.side section+section){padding-top:12px;border-top:1px solid var(--line)}
  :global(.side h2 small){color:var(--blue)}
  :global(.week){display:grid;grid-template-columns:repeat(7,1fr);gap:2px;margin:12px 0}
  :global(.villa .week button){min-width:0;flex-direction:column;gap:3px;padding:7px 0}
  :global(.week button[aria-pressed=true]){background:var(--soft);color:var(--blue)}
  :global(.week button small){font-size:12px}
  :global(.villa .event){font-size:14px;margin-top:8px;align-items:baseline}
  :global(.villa .event time){font-size:13px;font-weight:600;color:var(--blue);min-width:43px}
  :global(.villa .task,.villa .notice){font-size:14px;margin-top:6px;min-height:31px;overflow-wrap:anywhere}
  :global(.villa .task){cursor:pointer}
  :global(.task input){accent-color:#578fe4;width:17px;height:17px;margin:0;flex:none}
  :global(.task input:checked+span){color:var(--sub);text-decoration:line-through}
  :global(.villa .mini,.villa .notice button){min-height:34px;width:34px;flex:none;color:var(--sub)}
  :global(.villa .mini){background:var(--tint)}
  :global(.villa form){margin-top:8px}
  :global(.villa form input){font:inherit;font-size:16px;flex:1;min-width:0;border:1px solid var(--line);border-radius:8px;background:var(--tint);padding:7px;color:inherit}
  :global(.villa form button){color:var(--blue)}
  :global(.notice){justify-content:space-between;color:var(--sub)}
  :global(.notice svg){width:15px}
  :global(.tip){margin-top:auto;background:var(--soft);color:var(--ink);border-radius:16px;padding:15px}
  :global(.tip h2){color:var(--blue);font-size:15px}
  :global(.tip h2 small){margin-left:auto;font-size:12px}
  :global(.villa .tip p){font-size:14px;margin:10px 0;line-height:1.55}
  :global(.villa .tip button){font-size:13px;padding:0 10px}
  :global(.villa .apply){color:#f2f7ff;background:#234b89}
  :global(.presets){display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:14px}
  :global(.villa .presets button){background:var(--paper);min-height:60px;border-radius:15px}
  :global(.villa .presets button[aria-pressed=true]){background:light-dark(#cadfff,#354e76);color:var(--blue)}
  :global(.villa .feedback){padding:12px 3px 0;font-size:13px;color:var(--sub)}
  :global(.villa:has(> .layout.live)){display:flex;flex-direction:column;min-height:min(100dvh,1440px);padding-block:clamp(8px,1dvh,16px)}
  :global(.villa .mast:has(+ .layout.live)){padding-bottom:clamp(8px,1dvh,14px)}
  @container dashboard (width > 715px){
    /* Size the second row from the viewport, not the expanded device list. */
    :global(.villa .layout.live){flex:1 0 auto;grid-template-rows:auto minmax(min-content,1fr);row-gap:clamp(8px,1dvh,14px)}
    :global(.live .side){contain:size;overflow:auto}
    :global(.live .side section:has(details[open])){min-height:10rem;overflow:auto}
    :global(.live .side .readings){max-height:none;overflow:visible}
    :global(.villa .live .bar){padding-block:clamp(4px,.5dvh,8px)}
    :global(.villa .live .tools){padding-block:clamp(3px,.4dvh,7px)}
    /* Keep at least a 300px-wide model above the 50px camera strip. */
    :global(.villa .live .stage){container-type:size;flex:9 0 294px}
    :global(.villa .live .model){width:min(100%,652px,100cqh * var(--ratio))}
    :global(.villa .live :is(.energy,.timecard)){padding-block:clamp(6px,.8dvh,12px)}
    :global(.live .plot){margin-top:13px}
    :global(.live .labels){margin-top:7px;row-gap:3px}
    :global(.live .energy.surface :is(.liveChart,.waiting)){height:clamp(108px,12dvh,156px)}
    :global(.villa .live .meter .stat){padding-block:clamp(2px,1dvh - 7px,6px)}
    :global(.villa .live .timecard){gap:6px}
    :global(.live .clocktext time){font-size:clamp(30px,min(3.8cqw,3.8dvh),46px)}
    :global(.live .dial){width:clamp(60px,min(7cqw,7dvh),86px)}
    :global(.live .forecast){padding-top:6px}
    :global(.live .daystrip){margin:4px 0}
    :global(.villa .live .daystrip button){gap:1px;padding-block:2px}
  }
  @container dashboard (width <= 715px){
    :global(.live .energy.surface :is(.liveChart,.waiting)){height:clamp(128px,16dvh,144px)}
    :global(.live .dns :is(.dnsChart,.waiting)){height:100px}
  }
  @container (max-width:900px){
    :global(.villa .layout){gap:10px;grid-template-columns:minmax(0,1fr) 249px}
    :global(.villa .energy .intervalPicker){display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12px;margin-top:8px;min-width:0}
    :global(.villa .intervalPicker select){appearance:auto;min-width:0;max-width:100%;padding:0 6px;font-size:14px;background:#30466a;color:#fff;color-scheme:dark}
    :global(.villa .side){padding:13px}
    :global(.energyBlock){grid-template-columns:minmax(0,1fr) 118px;gap:8px}
    :global(.villa .stat){padding:8px 10px}
    :global(.villa .energy .row h2){font-size:14px}
    :global(.energy small,.tag){font-size:12px}
    :global(.tag b){display:block;margin-left:13px}
    :global(.villa .bar){padding:9px}
    :global(.villa .controls){padding:12px}
    :global(.villa .modes button){padding:0 7px}
    :global(.villa .energy){padding:14px}
    :global(.villa .timecard){padding:12px}
    :global(.villa .daystrip){gap:1px}
    :global(.villa .tip){padding:12px}
  }
  @container (max-width:715px){
    :global(.villa .layout){grid-template-columns:minmax(0,1fr)}
    :global(.villa .timecard){grid-row:1;gap:10px;padding:13px 16px}
    :global(.dial){width:64px}
    :global(.dial::before){inset:4px}
    :global(.dial i){width:2px;left:calc(50% - 1px)}
    :global(.timeRow){padding:0 3px}
    :global(.clocktext time){font-size:30px}
    :global(.energyBlock){grid-template-columns:minmax(0,1fr) 132px}
    :global(.villa .side){display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;padding:16px}
    :global(.side section+section){border:0;padding:0}
    :global(.tip){margin-top:0}
    :global(.villa .tools button){flex-direction:column;padding:4px 6px;flex:1;font-size:12px}
  }
  @container dashboard (max-width:525px){
    :global(.villa .side){display:flex}
    :global(.side section+section){border-top:1px solid var(--line);padding-top:12px}
    :global(.villa .status){font-size:13px;gap:12px}
    :global(.villa .mast){padding-bottom:12px}
    :global(.villa .bar){display:grid;grid-template-columns:1fr}
    :global(.villa .levels button){flex:1;font-size:12px;padding:0 2px}
    :global(.villa .tabs){justify-self:start}
    :global(.villa .stage){padding-bottom:0}
    :global(.villa .rotate){top:-52px;bottom:auto;left:auto;right:9px}
    :global(.villa .tools button){font-size:11px;padding:4px 1px}
    :global(.villa .tools){gap:1px}
    :global(.energyBlock){grid-template-columns:minmax(0,1fr) 98px;gap:6px}
    :global(.villa .stat){align-items:center;justify-items:center;padding:6px}
    :global(.statname){font-size:12px;gap:4px}
    :global(.statname svg){width:15px;height:15px}
    :global(.stat strong){font-size:18px;display:grid;justify-items:center}
    :global(.villa .energy){padding:12px 9px}
    :global(.villa .energy .row){gap:4px}
    :global(.villa .presets button){flex-direction:column;font-size:12px;gap:4px}
    :global(.presets){gap:5px}
    :global(.plot){grid-template-columns:26px minmax(0,1fr);gap:4px}
    :global(.ticks){margin-left:30px}
    :global(.tag::before){width:6px;height:6px;margin-right:3px}
    :global(.tag b){margin-left:0}
    :global(.bins){height:114px}
    :global(.villa .roomstats){font-size:13px;gap:5px}
    :global(.villa .step){margin-left:auto}
    :global(.villa .modes){flex:1}
    :global(.villa .modes button){flex:1}
  }
  @container dashboard (max-width:385px){
    :global(.villa .tabs){margin-block:20px}
    :global(.villa .rotate){display:grid;grid-template-columns:repeat(3,40px);top:-89px}
  }
  @container (max-width:350px){
    :global(.energyBlock){grid-template-columns:minmax(0,1fr) 80px}
    :global(.villa .statname svg){display:none}
    :global(.villa .energy .labels){display:grid;gap:2px}
    :global(.tag b){display:inline;margin-left:3px}
    :global(.villa .energy .row svg){display:none}
    :global(.villa .timecard){padding:12px}
  }
  @media (prefers-reduced-motion:reduce){:global(.villa button){transition:none}}
</style>
