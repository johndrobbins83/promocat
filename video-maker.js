// PromoCat video maker: a 30 or 45 second clip of one of your own tracks with the visualizer of your
// choice, as an MP4 for Instagram, TikTok and YouTube Shorts. Everything happens on this device.
//
// Frames are drawn by the app's own visualizer views, one at a time at exact moments of the track,
// and encoded with WebCodecs (H.264 video, AAC audio) into an MP4 (vendor/mp4-muxer.js). This is
// usually faster than real time and doesn't depend on the device keeping up. Where WebCodecs can't
// do it, the clip is recorded in real time instead (MediaRecorder), which takes as long as the clip.
//
// Loaded by openVideoMaker() in index.html; uses the app's globals (vizSpectrum, vizCover, mixAudio …).
(() => {
  const FPS = 30;
  const VIEWS = [['spectrum', 'Spectrum'], ['scope', 'Scope'], ['xy', 'Stereo'], ['dance', 'Dancer'], ['cover', 'Cover']];
  const SHAPES = { tall: { W: 1080, H: 1920, name: 'Tall 9:16', bps: 8e6 }, square: { W: 1080, H: 1080, name: 'Square 1:1', bps: 6e6 } };
  const V = { t: null, buf: null, pcm: null, view: 'spectrum', shape: 'tall', len: 30, start: 0, dur: 0, best: 0,
    cover: null, mark: null, layer: null, layerKey: '', cv: null, vc: null, stage: 'setup', err: '', pct: 0, cancel: false,
    blob: null, blobUrl: '', prev: null, seq: 0, live: false, realtime: false };
  const $ = s => document.querySelector('#vid-mk ' + s);
  const clock = s => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  // ── the dialog ──
  function shell() {
    if (document.getElementById('vid-mk')) return;
    const st = document.createElement('style');
    st.textContent = `
#vid-mk { display: none; position: fixed; inset: 0; z-index: 99990; color-scheme: dark; background: rgba(0,0,0,.7); font-family: var(--s-font); color: var(--s-text); }
#vid-mk.open { display: grid; place-items: center; } #vid-mk *, #vid-mk { box-sizing: border-box; }
#vid-mk :is(h2, h3, p) { margin: 0; color: inherit; font-family: inherit; text-shadow: none; }
#vid-mk .sm-top h2 small { display: block; font-size: 14px; font-weight: 400; color: var(--s-dim); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.vm-box { width: min(880px, calc(100vw - 32px)); height: auto; max-height: calc(100dvh - 32px); }
@media (max-width: 600px) { .vm-box { width: 100vw; height: 100dvh; max-height: 100dvh; border-radius: 0; } }
.vm-grid { display: grid; grid-template-columns: minmax(0, 300px) minmax(0, 1fr); gap: 24px; align-items: start; }
@media (max-width: 700px) { .vm-grid { grid-template-columns: minmax(0, 1fr); gap: 16px; } }
.vm-stage { position: relative; display: grid; place-items: center; }
.vm-stage canvas, .vm-stage video { display: block; width: 100%; max-height: min(56vh, 540px); object-fit: contain; border-radius: 14px; background: #050607; }
.vm-stage canvas.tall, .vm-stage video.tall { aspect-ratio: 9 / 16; } .vm-stage canvas.square, .vm-stage video.square { aspect-ratio: 1; }
@media (max-width: 700px) { .vm-stage canvas, .vm-stage video { width: auto; max-width: 100%; height: min(46vh, 420px); } }
.vm-play { position: absolute; left: 50%; top: 50%; transform: translate(-50%, -50%); display: grid; place-items: center; width: 64px; height: 64px; border: 0; border-radius: 50%; background: rgba(0,0,0,.6); color: #fff; cursor: pointer; }
.vm-play svg { width: 28px; height: 28px; fill: currentColor; } .vm-play.on { opacity: 0; } .vm-stage:hover .vm-play.on, .vm-play.on:focus-visible { opacity: 1; }
.vm-opts { display: grid; gap: 18px; }
.vm-opts h3 { margin-bottom: 8px; font-size: 14px; font-weight: 600; color: var(--s-dim); }
.vm-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.vm-chips button { min-height: 42px; padding: 0 16px; border: 1px solid #4a524e; border-radius: 999px; background: none; color: var(--s-text); font: 500 15px/1 var(--s-font); cursor: pointer; }
.vm-chips button[aria-pressed=true] { border-color: var(--s-acc); background: var(--s-acc); color: #0b0d0c; font-weight: 700; }
.vm-chips button:disabled { opacity: .45; cursor: default; }
.vm-tl { position: relative; height: 64px; border-radius: 10px; background: #0b0e0d; cursor: grab; touch-action: none; user-select: none; -webkit-user-select: none; }
.vm-tl.drag { cursor: grabbing; } .vm-tl.edge { cursor: ew-resize; } .vm-tl.off { cursor: default; opacity: .6; }
.vm-tl:focus-visible { outline: 2px solid var(--s-acc); outline-offset: 2px; }
.vm-tl canvas { display: block; width: 100%; height: 100%; }
.vm-tlt { display: flex; justify-content: space-between; align-items: baseline; margin-top: 6px; font-size: 13px; color: var(--s-dim); font-variant-numeric: tabular-nums; }
.vm-tlt output { font-size: 14px; font-weight: 600; color: var(--s-text); }
.vm-tlc { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; margin-top: 10px; font-size: 14px; color: var(--s-dim); }
.vm-tlc label { display: inline-flex; align-items: center; gap: 6px; }
.vm-tlc input { width: 84px; height: 40px; padding: 0 10px; border: 1px solid #4a524e; border-radius: 10px; background: #0b0e0d; color: var(--s-text); font: 600 15px/1 var(--s-font); font-variant-numeric: tabular-nums; }
.vm-tlc input:focus { outline: 2px solid var(--s-acc); outline-offset: 1px; border-color: transparent; }
.vm-tll { font-variant-numeric: tabular-nums; color: var(--s-text); }
.vm-zoom { display: inline-flex; gap: 6px; margin-left: auto; }
.vm-zoom button { width: 40px; height: 40px; border: 1px solid #4a524e; border-radius: 50%; background: none; color: var(--s-text); font: 600 20px/1 var(--s-font); cursor: pointer; }
.vm-zoom button:disabled { opacity: .4; cursor: default; }
.vm-tlc + .vm-note { margin-top: 8px; }
.vm-cap { display: grid; gap: 8px; }
.vm-cap label { display: grid; grid-template-columns: 56px minmax(0, 1fr); align-items: center; gap: 10px; font-size: 14px; color: var(--s-dim); }
.vm-cap input { min-width: 0; height: 42px; padding: 0 12px; border: 1px solid #4a524e; border-radius: 10px; background: #0b0e0d; color: var(--s-text); font: 500 15px/1 var(--s-font); }
.vm-cap input:focus { outline: 2px solid var(--s-acc); outline-offset: 1px; border-color: transparent; }
.vm-cap + .vm-link { margin-top: 8px; } .vm-link[hidden] { display: none; }
.vm-link { padding: 0; border: 0; background: none; color: var(--s-acc); font: inherit; font-size: 14px; text-decoration: underline; cursor: pointer; }
.vm-go { display: inline-flex; align-items: center; justify-content: center; gap: 8px; min-height: 52px; padding: 0 28px; border: 0; border-radius: 26px; background: var(--s-acc); color: #0b0d0c; font: 700 16px/1 var(--s-font); cursor: pointer; }
.vm-go.alt { background: var(--s-2); color: var(--s-text); } .vm-go:disabled { opacity: .5; cursor: default; }
.vm-acts { display: flex; flex-wrap: wrap; gap: 10px; }
.vm-bar { height: 8px; border-radius: 4px; background: #2a302e; overflow: hidden; } .vm-bar i { display: block; height: 100%; width: 0; background: var(--s-acc); transition: width .2s; }
.vm-note { font-size: 13px; line-height: 1.5; color: var(--s-dim); } .vm-err { color: #ff8a80; font-size: 14px; line-height: 1.45; }
.vm-wait { display: flex; flex-direction: column; align-items: center; gap: 10px; padding: 60px 20px; text-align: center; }
.vm-spin { width: 26px; height: 26px; border: 3px solid #3a413e; border-top-color: var(--s-acc); border-radius: 50%; animation: vmspin 1s linear infinite; }
@keyframes vmspin { to { transform: rotate(360deg); } } @media (prefers-reduced-motion: reduce) { .vm-spin { animation-duration: 3s; } }
.vm-lock h3 { font-size: 18px; margin-bottom: 8px; } .vm-lock p { color: var(--s-dim); line-height: 1.5; margin-top: 8px !important; }`;
    document.head.append(st);
    const d = document.createElement('div');
    d.id = 'vid-mk';
    d.innerHTML = '<div class="sm-box vm-box" role="dialog" aria-modal="true" aria-labelledby="vm-title"></div>';
    d.addEventListener('click', e => { if (e.target === d) close(); });
    d.addEventListener('keydown', e => { if (e.key === 'Escape') { e.stopPropagation(); close(); } });
    document.body.append(d);
  }
  // Free: 30 seconds at most. Plus and Pro: up to 45. The PromoCat logo is on every video for now;
  // to take it off paid videos, make logo() return !paid().
  const paid = () => ['plus', 'pro', 'label', 'admin'].includes(currentUser?.role);
  const logo = () => true;
  const maxLen = () => paid() ? 45 : 30;
  function close() {
    stopPreview(); V.cancel = true; V.seq++;
    document.getElementById('vid-mk')?.classList.remove('open');
    if (V.blobUrl) URL.revokeObjectURL(V.blobUrl);
    Object.assign(V, { blob: null, blobUrl: '', buf: null, pcm: null, layer: null, layerKey: '', stage: 'setup' });
    window._vizTrackFor = null; window._vidBusy = false;
  }

  function render() {
    const box = $('.vm-box'), t = V.t; if (!box || !t) return;
    const head = `<div class="sm-top"><h2 id="vm-title">Make a video<small>${esc(t.title || 'Untitled')}${t.artist ? ' · ' + esc(t.artist) : ''}</small></h2><button type="button" aria-label="Close" data-a="close">✕</button></div>`;
    let body;
    if (V.stage === 'load') body = `<div class="vm-wait" role="status"><span class="vm-spin"></span>${esc(V.err || 'Getting the track ready…')}</div>`;
    else if (V.stage === 'fail') body = `<p class="vm-err" role="alert">${esc(V.err)}</p>`;
    else {
      const chip = (k, v, label, on, dis) => `<button type="button" data-${k}="${v}" aria-pressed="${on}"${dis ? ' disabled' : ''}>${label}</button>`;
      const busy = V.stage === 'make', done = V.stage === 'done', maxStart = Math.max(0, V.dur - V.len);
      const opts = done ? `<div class="vm-opts"><h3>Your video is ready</h3><p class="vm-note">${tlen(tlLen())}, ${SHAPES[V.shape].name.toLowerCase()}, ${V.blob.type.includes('mp4') ? 'MP4' : 'WebM'}, ${(V.blob.size / 1048576).toFixed(1)} MB.${V.blob.type.includes('mp4') ? '' : ' This browser can only save WebM: some apps want MP4, so if one refuses it, make the video in Chrome or Safari.'}</p>
          <div class="vm-acts">${navigator.canShare?.({ files: [vmFile()] }) ? '<button type="button" class="vm-go" data-a="share">Share</button>' : ''}<button type="button" class="vm-go${navigator.canShare?.({ files: [vmFile()] }) ? ' alt' : ''}" data-a="save">Download</button><button type="button" class="vm-go alt" data-a="again">Make another</button></div>
          <div><h3>Post it on</h3><div class="vm-chips vm-post" role="group" aria-label="Post it on">${Object.entries(POST).map(([id, [n]]) => `<button type="button" data-post="${id}">${n}</button>`).join('')}</div>
          <p class="vm-note" style="margin-top:8px" aria-live="polite">${V.posted ? `Saved to your downloads. On the ${esc(POST[V.posted][0])} page that opened, upload it from there.` : shareFirst() ? 'Opens the share menu: pick the app to post it with.' : 'Saves the video and opens the site, ready for you to upload it.'}</p></div></div>`
        : `<div class="vm-opts">
          <div><h3>View</h3><div class="vm-chips" role="group" aria-label="View">${VIEWS.map(([id, n]) => chip('view', id, n, V.view === id, busy)).join('')}</div></div>
          <div><h3>Shape</h3><div class="vm-chips" role="group" aria-label="Shape">${Object.entries(SHAPES).map(([id, s]) => chip('shape', id, s.name, V.shape === id, busy)).join('')}</div></div>
          <div><h3>Text on the video</h3><div class="vm-cap">
            <label>Title <input type="text" data-cap="title" maxlength="80" autocomplete="off" value="${esc(V.capT)}"${busy ? ' disabled' : ''}></label>
            <label>Artist <input type="text" data-cap="artist" maxlength="80" autocomplete="off" value="${esc(V.capA)}"${busy ? ' disabled' : ''}></label>
            <label>Tag <input type="text" data-cap="tag" maxlength="31" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="@yourname" aria-label="Social media tag" value="${esc(V.capTag)}"${busy ? ' disabled' : ''}></label></div>
            ${busy ? '' : `<button type="button" class="vm-link" data-a="captrack"${capEdited() ? '' : ' hidden'}>Use the track’s title and artist</button>`}
            <p class="vm-note" style="margin-top:6px">Changes only the video, not your track. Your tag is kept for your next video.</p></div>
          <div><h3>Length</h3><div class="vm-chips" role="group" aria-label="Length">${[30, 45].map(n => chip('len', n, n + ' seconds' + (n > maxLen() ? ' (Plus)' : ''), Math.abs(tlLen() - Math.min(n, V.dur)) < 0.05, busy || n > maxLen() || (n > V.dur && n !== 30))).join('')}</div></div>
          <div><h3 id="vm-start-h">Part of the track</h3><div class="vm-tl${busy ? ' off' : ''}" role="slider" tabindex="${busy ? -1 : 0}" aria-labelledby="vm-start-h" aria-valuemin="0" aria-valuemax="${Math.round(Math.max(0, V.dur - tlLen()))}" aria-valuenow="${Math.round(V.start)}" aria-valuetext="${tlText()}"${busy ? ' aria-disabled="true"' : ''}><canvas aria-hidden="true"></canvas></div>
            <div class="vm-tlt"><span class="vm-v0"></span><output></output><span class="vm-v1"></span></div>
            <div class="vm-tlc">
              <label>From <input type="text" inputmode="decimal" autocomplete="off" spellcheck="false" data-tt="from" value="${tclock(V.start)}"${busy ? ' disabled' : ''}></label>
              <label>To <input type="text" inputmode="decimal" autocomplete="off" spellcheck="false" data-tt="to" value="${tclock(V.start + tlLen())}"${busy ? ' disabled' : ''}></label>
              <span class="vm-tll">${tlen(tlLen())}</span>
              <span class="vm-zoom" role="group" aria-label="Zoom"><button type="button" data-z="-1" aria-label="Zoom out"${busy || V.zoom <= 1 ? ' disabled' : ''}>−</button><button type="button" data-z="1" aria-label="Zoom in"${busy || V.zoom >= ZMAX ? ' disabled' : ''}>+</button></span>
            </div>
            ${busy ? '' : `<p class="vm-note">Drag the highlighted part to move it, or its edges to make it shorter${tlLen() < Math.min(maxLen(), V.dur) - 0.05 ? ' or longer' : ''}. Zoom in to place it exactly, or type the times. ${MINLEN} to ${Math.min(maxLen(), Math.floor(V.dur))} seconds.</p>`}
            ${V.terr ? `<p class="vm-err" role="alert">${esc(V.terr)}</p>` : V.tinfo ? `<p class="vm-note" role="status">${esc(V.tinfo)}</p>` : ''}
            ${!busy && V.dur > tlLen() + 0.25 && Math.abs(V.start - V.best) > 0.25 ? '<button type="button" class="vm-link" data-a="best">Back to the loudest part</button>' : ''}</div>
          ${busy ? `<div><div class="vm-bar" role="progressbar" aria-label="Making the video" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(V.pct)}"><i style="width:${V.pct}%"></i></div><p class="vm-note" style="margin-top:8px" aria-live="polite">${V.realtime ? 'Recording in real time on this device: about ' + tlen(tlLen()) + '.' : 'Making your video…'} ${Math.round(V.pct)}%</p></div>
            <div class="vm-acts"><button type="button" class="vm-go alt" data-a="cancel">Cancel</button></div>`
          : `<div class="vm-acts"><button type="button" class="vm-go" data-a="make">Make video</button></div>`}
          ${V.err ? `<p class="vm-err" role="alert">${esc(V.err)}</p>` : ''}
          <p class="vm-note">Made on this device. Only your own tracks can be made into videos.${logo() ? ' Videos carry The PromoCat logo.' : ''}${paid() ? '' : ' Free videos run up to 30 seconds; Plus and Pro allow 45.'}</p></div>`;
      body = `<div class="vm-grid"><div class="vm-stage">${done ? `<video class="${V.shape}" src="${V.blobUrl}" controls playsinline></video>` : `<canvas class="${V.shape}" aria-label="Preview of the video"></canvas>${busy ? '' : `<button type="button" class="vm-play${V.prev ? ' on' : ''}" data-a="preview" aria-label="${V.prev ? 'Stop the preview' : 'Play a preview'}">${V.prev ? ICON.pause : ICON.play}</button>`}`}</div>${opts}</div>`;
    }
    const sc = box.querySelector('.sm-body')?.scrollTop || 0;   // keep the place: a redraw mustn't scroll back to the top
    box.innerHTML = head + `<div class="sm-body">${body}</div>`;
    if (sc) box.querySelector('.sm-body').scrollTop = sc;
    const cv = $('.vm-stage canvas');
    if (cv) { const S = SHAPES[V.shape]; cv.width = S.W; cv.height = S.H; V.vc = cv; if (!V.prev && V.stage === 'setup') stillFrame(); }
    else V.vc = null;
    wire(box);
  }
  function wire(box) {
    box.querySelectorAll('[data-a]').forEach(b => b.onclick = () => act(b.dataset.a));
    box.querySelectorAll('[data-post]').forEach(b => b.onclick = () => post(b.dataset.post));
    box.querySelectorAll('[data-view]').forEach(b => b.onclick = () => { V.view = b.dataset.view; V.layerKey = ''; stopPreview(); render(); });
    box.querySelectorAll('[data-shape]').forEach(b => b.onclick = () => { V.shape = b.dataset.shape; V.layerKey = ''; stopPreview(); render(); });
    box.querySelectorAll('[data-len]').forEach(b => b.onclick = () => { V.len = Math.min(+b.dataset.len, V.dur); V.terr = V.tinfo = ''; V.best = loudest(V.len); V.start = V.best; V.v0 = null; stopPreview(); render(); });
    box.querySelectorAll('[data-cap]').forEach(i => {
      // no redraw of the dialog while typing: it would take the focus from the next box tapped
      i.oninput = () => {
        if (i.dataset.cap === 'tag') { V.capTag = i.value; try { localStorage.setItem('pc_vid_tag', i.value.trim()); } catch (e) {} }
        else if (i.dataset.cap === 'title') V.capT = i.value; else V.capA = i.value; V.layerKey = ''; if (!V.prev) stillFrame(); const b = $('[data-a=captrack]'); if (b) b.hidden = !capEdited(); };
    });
    box.querySelectorAll('[data-z]').forEach(b => b.onclick = () => zoomBy(+b.dataset.z > 0 ? 2 : 0.5));
    box.querySelectorAll('[data-tt]').forEach(i => { i.onchange = () => typed(i); i.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); i.blur(); } }; });
    const tl = box.querySelector('.vm-tl');
    if (tl) { tlShow(); if (!tl.classList.contains('off')) wireTl(tl); }
  }
  // ── the timeline: the track's waveform, the clip as a window on it (move it, or drag its edges to
  // change the length), zoom for exact placing, and the preview's place while it plays ──
  const MINLEN = 5, ZMAX = 32;
  const tlLen = () => Math.min(V.len, V.dur);
  const tclock = s => { s = Math.max(0, Math.round(s * 10) / 10); const m = Math.floor(s / 60), r = s - m * 60; return m + ':' + (r < 10 ? '0' : '') + r.toFixed(1); };
  const tlen = s => (Math.round(s * 10) / 10).toFixed(1).replace(/\.0$/, '') + ' seconds';
  const tlText = () => `From ${tclock(V.start)} to ${tclock(V.start + tlLen())}, ${tlen(tlLen())}, of ${clock(V.dur)}`;
  // a typed time: 1:23.4, 83.4 or 1:23
  function ptime(v) {
    const m = String(v).trim().replace(',', '.').match(/^(?:(\d+):)?(\d+(?:\.\d*)?)$/);
    if (!m) return null; const t = (+m[1] || 0) * 60 + +m[2]; return isFinite(t) ? t : null;
  }
  function typed(i) {
    let a = V.start, b = V.start + tlLen();
    const t = ptime(i.value), lim = Math.min(maxLen(), V.dur);
    V.terr = ''; V.tinfo = '';
    if (t == null) V.terr = 'Type a time like 1:05.5 or 65.5.';
    // From moves the clip and keeps its length where it can; To moves the end, and the start only if it must
    else if (i.dataset.tt === 'from') { const len = b - a; a = Math.max(0, Math.min(t, V.dur - Math.min(MINLEN, V.dur))); b = Math.min(V.dur, a + len); }
    else { const len = b - a; b = Math.max(Math.min(MINLEN, V.dur), Math.min(t, V.dur)); if (b - a < MINLEN) a = Math.max(0, b - len); if (b - a > lim) a = b - lim; }
    const a0 = V.start, b0 = V.start + tlLen();
    if (!V.terr && t != null && Math.abs((i.dataset.tt === 'from' ? a : b) - t) > 0.05) V.terr = `Clips run ${MINLEN} to ${lim} seconds within the track, so that was moved to ${tclock(i.dataset.tt === 'from' ? a : b)}.`;
    else if (!V.terr && i.dataset.tt === 'to' && Math.abs(a - a0) > 0.05) V.tinfo = b - a >= lim - 0.05 && lim < V.dur ? `The start moved to ${tclock(a)}: videos run up to ${lim} seconds${paid() ? '' : ' on the free plan'}.` : `The start moved to ${tclock(a)} to keep the clip at ${tlen(b - a)}.`;
    setClip(a, b - a); V.focus = i.dataset.tt === 'from' ? 'start' : 'end'; keepInView(); stopPreview(false); render();
  }
  function setClip(start, len) { V.len = Math.max(Math.min(MINLEN, V.dur), Math.min(len, maxLen(), V.dur)); V.start = Math.max(0, Math.min(start, V.dur - V.len)); }
  // the part of the track in view: all of it, or a window around the edge being placed
  function viewSpan() { return Math.max(Math.min(V.dur, 2), V.dur / (V.zoom || 1)); }
  function view() {
    const sp = viewSpan(); if (sp >= V.dur) return [0, V.dur];
    if (V.v0 == null) { const c = V.focus === 'end' ? V.start + tlLen() : V.focus === 'start' ? V.start : V.start + tlLen() / 2; V.v0 = c - sp / 2; }
    V.v0 = Math.max(0, Math.min(V.dur - sp, V.v0)); return [V.v0, V.v0 + sp];
  }
  function keepInView(edgeOnly) {
    const sp = viewSpan(); if (sp >= V.dur) return; const [v0, v1] = view(), e = V.focus === 'end' ? V.start + tlLen() : V.start, pad = edgeOnly ? 0 : sp * 0.08;
    if (e < v0 + pad) V.v0 = e - pad; else if (e > v1 - pad) V.v0 = e + pad - sp;
  }
  function zoomBy(k, at) {
    const z = Math.max(1, Math.min(ZMAX, (V.zoom || 1) * k)); if (z === (V.zoom || 1)) return;
    const [v0, v1] = view(), c = at ?? (V.focus === 'end' ? V.start + tlLen() : V.focus === 'start' ? V.start : (v0 + v1) / 2), f = (c - v0) / (v1 - v0);
    V.zoom = z; const sp = viewSpan(); V.v0 = sp >= V.dur ? null : c - f * sp;
    render(); $('.vm-zoom [data-z="' + (k > 1 ? 1 : -1) + '"]:not(:disabled)')?.focus({ preventScroll: true });
  }
  function peaks() {
    if (V.peaks && V.peaksFor === V.pcm) return V.peaks;
    const p = V.pcm, N = Math.min(20000, Math.max(600, Math.round(p.n / p.sr * 100))), out = new Float32Array(N), per = p.n / N; let top = 1e-6;
    for (let b = 0; b < N; b++) { let m = 0; for (let i = Math.floor(b * per), e = Math.min(p.n, Math.floor((b + 1) * per)); i < e; i += 4) { const v = Math.max(Math.abs(p.L[i]), Math.abs(p.R[i])); if (v > m) m = v; } out[b] = m; if (m > top) top = m; }
    for (let b = 0; b < N; b++) out[b] /= top;
    V.peaks = out; V.peaksFor = p; return out;
  }
  function tickStep(sp) { for (const s of [0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300]) if (sp / s <= 7) return s; return 600; }
  function drawTl(play) {
    const tl = $('.vm-tl'), cv = tl?.querySelector('canvas'); if (!cv || !V.pcm) return;
    const dpr = Math.min(3, window.devicePixelRatio || 1), W = Math.max(1, Math.round(cv.clientWidth * dpr)), H = Math.max(1, Math.round(cv.clientHeight * dpr));
    if (cv.width !== W || cv.height !== H) { cv.width = W; cv.height = H; }
    const g = cv.getContext('2d'), P = peaks(), acc = vizColors().a, len = tlLen(), [v0, v1] = view(), X = t => (t - v0) / (v1 - v0) * W;
    const x0 = X(V.start), x1 = X(V.start + len), step = 3 * dpr, bw = Math.max(1, 2 * dpr), top = 14 * dpr, mid = top + (H - top) / 2;
    g.clearRect(0, 0, W, H);
    // time marks along the top
    const ts = tickStep(v1 - v0); g.font = `500 ${10 * dpr}px Inter, sans-serif`; g.textBaseline = 'top';
    for (let t = Math.ceil(v0 / ts) * ts; t <= v1 + 1e-6; t += ts) { const x = X(t); g.fillStyle = 'rgba(255,255,255,.16)'; g.fillRect(Math.round(x), 0, dpr, top - 3 * dpr); g.fillStyle = 'rgba(255,255,255,.45)'; if (x < W - 30 * dpr) g.fillText(ts < 1 ? tclock(t) : clock(t), x + 3 * dpr, 1 * dpr); }
    // the clip's window
    g.fillStyle = acc; g.globalAlpha = 0.16; g.fillRect(x0, top, x1 - x0, H - top); g.globalAlpha = 1;
    const tPer = (v1 - v0) / W, pN = P.length / V.dur;
    for (let x = 0; x < W; x += step) {
      const a = v0 + x * tPer, b = a + step * tPer; let v = 0;
      for (let i = Math.floor(a * pN), e = Math.max(i + 1, Math.ceil(b * pN)); i < e && i < P.length; i++) if (P[i] > v) v = P[i];
      const h = Math.max(dpr, v * (H - top - 10 * dpr)), c = x + bw / 2, inside = c >= x0 && c <= x1;
      g.fillStyle = inside ? acc : 'rgba(255,255,255,.28)';
      if (inside && play != null && c <= X(play)) g.fillStyle = '#fff';
      g.fillRect(x, mid - h / 2, bw, h);
    }
    // the window's edges, with grips
    g.fillStyle = acc;
    for (const x of [x0, x1]) if (x > -10 * dpr && x < W + 10 * dpr) { g.fillRect(Math.round(x - dpr), top, 2 * dpr, H - top); rr(g, x - 5 * dpr, mid - 13 * dpr, 10 * dpr, 26 * dpr, 4 * dpr); g.fill(); }
    g.fillStyle = '#0b0e0d'; for (const x of [x0, x1]) for (const dy of [-5, 0, 5]) g.fillRect(x - 2.5 * dpr, mid + (dy - 0.5) * dpr, 5 * dpr, dpr);
    // the playhead
    if (play != null) { const px = X(play); g.fillStyle = '#fff'; g.fillRect(Math.round(px - dpr), top, 2 * dpr, H - top); g.beginPath(); g.arc(px, top + 4 * dpr, 4 * dpr, 0, 7); g.fill(); }
  }
  function tlShow(play) {
    drawTl(play);
    const o = $('.vm-tlt output'), tl = $('.vm-tl'), [v0, v1] = view(), z = V.zoom || 1;
    if (o) o.textContent = play != null ? `Playing ${tclock(play)}` : z > 1 ? `Zoomed ${z}×` : '';
    const a = $('.vm-v0'), b = $('.vm-v1'); if (a) a.textContent = z > 1 ? tclock(v0) : clock(v0); if (b) b.textContent = z > 1 ? tclock(v1) : clock(v1);
    if (play == null) {
      const f = $('[data-tt="from"]'), t = $('[data-tt="to"]'), l = $('.vm-tll');
      if (f && document.activeElement !== f) f.value = tclock(V.start); if (t && document.activeElement !== t) t.value = tclock(V.start + tlLen()); if (l) l.textContent = tlen(tlLen());
      if (tl) { tl.setAttribute('aria-valuenow', Math.round(V.start)); tl.setAttribute('aria-valuetext', tlText()); }
    }
  }
  function wireTl(tl) {
    const at = e => { const r = tl.getBoundingClientRect(), [v0, v1] = view(); return v0 + Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * (v1 - v0); };
    const px = e => { const r = tl.getBoundingClientRect(); return { x: e.clientX - r.left, w: r.width }; };
    let grab = null;   // { mode: 'move' | 'start' | 'end', off }
    const apply = t => {
      const lim = Math.min(maxLen(), V.dur), end = V.start + tlLen(), min = Math.min(MINLEN, V.dur);
      if (grab.mode === 'move') { V.start = Math.max(0, Math.min(V.dur - tlLen(), t - grab.off)); V.focus = 'mid'; }
      else if (grab.mode === 'start') { const a = Math.max(0, end - lim, Math.min(t, end - min)); setClip(a, end - a); V.focus = 'start'; keepInView(true); }
      else { const b = Math.min(V.dur, V.start + lim, Math.max(t, V.start + min)); setClip(V.start, b - V.start); V.focus = 'end'; keepInView(true); }
      V.terr = V.tinfo = ''; tlShow(); stillFrame();
    };
    tl.onpointerdown = e => {
      if (e.button > 0) return;
      e.preventDefault(); tl.focus({ preventScroll: true }); stopPreview(false);
      const t = at(e), { x, w } = px(e), [v0, v1] = view(), X = s => (s - v0) / (v1 - v0) * w, x0 = X(V.start), x1 = X(V.start + tlLen());
      const hit = e.pointerType === 'mouse' ? 10 : 22, d0 = Math.abs(x - x0), d1 = Math.abs(x - x1);
      // an edge (the nearer one, if they're close), the window itself, or elsewhere: the window centres there
      if (Math.min(d0, d1) <= hit) grab = { mode: d0 <= d1 ? 'start' : 'end' };
      else grab = { mode: 'move', off: t >= V.start && t <= V.start + tlLen() ? t - V.start : tlLen() / 2 };
      tl.setPointerCapture?.(e.pointerId); tl.classList.add(grab.mode === 'move' ? 'drag' : 'edge'); apply(t);
    };
    tl.onpointermove = e => {
      if (grab) { apply(at(e)); return; }
      if (e.pointerType === 'mouse') { const { x, w } = px(e), [v0, v1] = view(), X = s => (s - v0) / (v1 - v0) * w; tl.classList.toggle('edge', Math.min(Math.abs(x - X(V.start)), Math.abs(x - X(V.start + tlLen()))) <= 10); }
    };
    tl.onpointerup = tl.onpointercancel = () => {
      if (!grab) return; const m = grab.mode; grab = null; tl.classList.remove('drag', 'edge');
      if (m === 'move' && (V.zoom || 1) === 1) V.start = snapBar(V.start);   // whole clip, whole track: land on a bar
      V.best = loudest(tlLen()); render(); $('.vm-tl')?.focus({ preventScroll: true });
    };
    tl.onwheel = e => {
      if (e.ctrlKey) { e.preventDefault(); zoomBy(e.deltaY < 0 ? 2 : 0.5, at(e)); }
      else if ((V.zoom || 1) > 1 && Math.abs(e.deltaX) > Math.abs(e.deltaY)) { e.preventDefault(); V.v0 = view()[0] + e.deltaX / tl.clientWidth * viewSpan(); tlShow(); }
    };
    tl.onkeydown = e => {
      const bpm = +(V.t.beatBpm || V.t.bpm) || 0, bar = bpm >= 60 && bpm <= 200 ? 240 / bpm : 1, k = e.key;
      if (k === '+' || k === '=') { e.preventDefault(); zoomBy(2); return; } if (k === '-' || k === '_') { e.preventDefault(); zoomBy(0.5); return; }
      let t = null;
      if (k === 'ArrowLeft' || k === 'ArrowDown') t = V.start - bar * (e.shiftKey ? 4 : 1);
      else if (k === 'ArrowRight' || k === 'ArrowUp') t = V.start + bar * (e.shiftKey ? 4 : 1);
      else if (k === 'PageDown') t = V.start - bar * 8; else if (k === 'PageUp') t = V.start + bar * 8;
      else if (k === 'Home') t = 0; else if (k === 'End') t = V.dur;
      if (t == null) return;
      e.preventDefault(); stopPreview(false); V.start = Math.max(0, Math.min(V.dur - tlLen(), t)); V.focus = 'start'; keepInView(); tlShow(); stillFrame();
    };
  }
  async function act(a) {
    if (a === 'close') close();
    else if (a === 'preview') V.prev ? stopPreview() : startPreview();
    else if (a === 'captrack') { V.capT = V.t.title || ''; V.capA = V.t.artist || ''; V.layerKey = ''; render(); }
    else if (a === 'best') { V.start = V.best; render(); }
    else if (a === 'make') make();
    else if (a === 'cancel') V.cancel = true;
    else if (a === 'again') { if (V.blobUrl) URL.revokeObjectURL(V.blobUrl); V.blob = null; V.blobUrl = ''; V.posted = ''; V.stage = 'setup'; render(); }
    else if (a === 'save') { const f = vmFile(), u = URL.createObjectURL(f), l = document.createElement('a'); l.href = u; l.download = f.name; document.body.append(l); l.click(); l.remove(); setTimeout(() => URL.revokeObjectURL(u), 4000); }
    else if (a === 'share') { try { await navigator.share({ files: [vmFile()], title: V.t.title || 'PromoCat' }); } catch (e) { if (e.name !== 'AbortError') notify('😾', 'Couldn’t share the video. Try Download instead.'); } }
  }
  // where to post: on a phone the share menu hands the file to the app itself; elsewhere the video is
  // saved and the site's upload page opened (sites can't be handed a file from another site)
  const POST = { instagram: ['Instagram', 'https://www.instagram.com/'], tiktok: ['TikTok', 'https://www.tiktok.com/tiktokstudio/upload'],
    youtube: ['YouTube Shorts', 'https://www.youtube.com/upload'], facebook: ['Facebook', 'https://www.facebook.com/'], x: ['X', 'https://x.com/compose/post'] };
  const shareFirst = () => matchMedia('(pointer: coarse)').matches && !!navigator.canShare?.({ files: [vmFile()] });
  async function post(id) {
    const P = POST[id]; if (!P || !V.blob) return;
    if (shareFirst()) { try { await navigator.share({ files: [vmFile()], title: V.t.title || 'PromoCat' }); } catch (e) { if (e.name !== 'AbortError') notify('😾', 'Couldn’t share the video. Try Download instead.'); } return; }
    window.open(P[1], '_blank', 'noopener');
    act('save'); V.posted = id; render();
  }
  // a tag as it's shown: one @name, no spaces
  function vmTag(v) { const n = String(v || '').trim().replace(/^@+/, '').replace(/\s+/g, '').replace(/[^\p{L}\p{N}._-]/gu, '').slice(0, 30); return n ? '@' + n : ''; }
  const capEdited = () => V.capT !== (V.t.title || '') || V.capA !== (V.t.artist || '');
  function vmFile() {
    const own = [V.capA.trim(), V.capT.trim()].filter(Boolean), base = (own.length ? own : [V.t.artist, V.t.title].filter(Boolean)).join(' - ').replace(/[\\/:*?"<>|]+/g, '').trim() || 'PromoCat';
    return new File([V.blob], base + (V.blob.type.includes('mp4') ? '.mp4' : '.webm'), { type: V.blob.type });
  }

  // ── the track: decoded once; the visual copy and the loudest stretch ──
  async function open(t) {
    shell(); stopPreview(); V.cancel = true;
    pausePlayer();
    Object.assign(V, { t, capT: t.title || '', capA: t.artist || '', capTag: (() => { try { return localStorage.getItem('pc_vid_tag') || ''; } catch (e) { return ''; } })(), buf: null, pcm: null, err: '', stage: 'load', blob: null, posted: '', layerKey: '', cover: null, seq: V.seq + 1 });
    document.getElementById('vid-mk').classList.add('open');
    render();
    const seq = V.seq;
    try {
      const [buf] = await Promise.all([mixAudio(t), loadArt(t), document.fonts?.load('400 72px Righteous').catch(() => {}), document.fonts?.load('600 40px Inter').catch(() => {})]);
      if (seq !== V.seq) return;
      if (!buf) throw new Error('nofile');
      V.buf = buf; V.dur = buf.duration;
      V.pcm = await pcmFromBufferAsync(buf, null);
      if (seq !== V.seq) return;
      if (V.len > maxLen() || V.len < MINLEN) V.len = 30;
      V.len = Math.min(V.len, V.dur); V.zoom = 1; V.v0 = null; V.focus = 'mid'; V.terr = V.tinfo = '';
      V.best = loudest(V.len); V.start = V.best;
      V.stage = 'setup'; render();
      warmDancer();
    } catch (e) {
      if (seq !== V.seq) return;
      V.stage = 'fail';
      V.err = e.message === 'nofile' ? 'This track can’t be read in full here. Videos work on files uploaded to PromoCat.' : 'Couldn’t get the track ready. Check your connection and try again.';
      render();
    }
  }
  // the loudest stretch of this length, from the start of a bar where the beat grid is known
  function loudest(len) {
    const p = V.pcm, sr = p.sr, hop = Math.round(sr / 2), nb = Math.floor(p.n / hop), E = new Float64Array(nb);
    for (let b = 0; b < nb; b++) { let e = 0; for (let i = b * hop, end = i + hop; i < end; i += 4) { const l = p.L[i], r = p.R[i]; e += l * l + r * r; } E[b] = e; }
    const w = Math.min(nb, Math.round(len * 2)); let s = 0, best = 0, bi = 0;
    for (let b = 0; b < nb; b++) { s += E[b]; if (b >= w) s -= E[b - w]; if (b >= w - 1 && s > best) { best = s; bi = b - w + 1; } }
    return snapBar(bi / 2);
  }
  function snapBar(s) {
    const t = V.t, bpm = +(t.beatBpm || t.bpm) || 0, max = Math.max(0, V.dur - V.len);
    if (bpm >= 60 && bpm <= 200) { const bar = 240 / bpm, off = t.downbeatOffset ?? t.beatOffset ?? 0; s = off + Math.round((s - off) / bar) * bar; if (s > max) s -= bar; }
    return Math.max(0, Math.min(max, s));
  }
  // the dancer works out the track's sections a slice at a time: let it finish before the first frame
  async function warmDancer() { for (let i = 0; i < 4000 && V.pcm && !danceAnalysis(V.pcm); i++) if (i % 20 === 19) await sleep(0); }
  // images the canvas may use: same-site, or allowed by the server, so the video can still be made from it
  function img(src, cors) { return new Promise(ok => { const i = new Image(); if (cors) i.crossOrigin = 'anonymous'; i.decoding = 'async'; i.onload = () => ok(i); i.onerror = () => ok(null); i.src = src; }); }
  async function loadArt(t) {
    V.cover = null;
    const u = t.artUrl && !String(t.artUrl).startsWith('data:image/svg') ? t.artUrl : '';
    if (!u) return;
    let im = u.startsWith('data:') || u.startsWith('blob:') ? await img(u) : await img(u, true);
    if (!im && !u.startsWith('data:')) { try { const r = await fetch(u, { mode: 'cors' }); if (r.ok) { const b = URL.createObjectURL(await r.blob()); im = await img(b); } } catch (e) {} }
    if (im && clean(im)) V.cover = im;
  }
  function clean(im) { try { const c = document.createElement('canvas'); c.width = c.height = 2; const g = c.getContext('2d'); g.drawImage(im, 0, 0, 2, 2); g.getImageData(0, 0, 1, 1); return true; } catch (e) { return false; } }

  // ── drawing a frame ──
  // the parts that don't move (background, name, track, title): drawn once per view and shape
  function layer() {
    const key = V.shape + V.view + (V.cover ? 1 : 0) + (logo() ? 'b' : '') + '|' + V.capT + '|' + V.capA + '|' + V.capTag;
    if (V.layer && V.layerKey === key) return V.layer;
    const S = SHAPES[V.shape], c = document.createElement('canvas'), o = document.createElement('canvas'); c.width = o.width = S.W; c.height = o.height = S.H;
    const t = V.t, tall = V.shape === 'tall', col = vizColors();
    let g = c.getContext('2d');
    g.fillStyle = '#06080a'; g.fillRect(0, 0, S.W, S.H);
    if (V.cover) {   // the cover, blurred right out, as the backdrop (scaled down and up: works where canvas filters don't)
      const s = document.createElement('canvas'); s.width = 18; s.height = Math.round(18 * S.H / S.W);
      const sg = s.getContext('2d'), im = V.cover, k = Math.max(s.width / im.width, s.height / im.height);
      sg.drawImage(im, (s.width - im.width * k) / 2, (s.height - im.height * k) / 2, im.width * k, im.height * k);
      g.imageSmoothingQuality = 'high'; g.globalAlpha = 0.85; g.drawImage(s, 0, 0, S.W, S.H); g.globalAlpha = 1;
    }
    const gr = g.createLinearGradient(0, 0, 0, S.H); gr.addColorStop(0, 'rgba(3,5,6,.55)'); gr.addColorStop(1, 'rgba(3,5,6,.8)'); g.fillStyle = gr; g.fillRect(0, 0, S.W, S.H);
    if (V.view !== 'cover') { g.fillStyle = 'rgba(0,0,0,.5)'; g.fillRect(0, 0, S.W, S.H); }
    // the words sit over the picture: on a see-through layer drawn on top
    g = o.getContext('2d');
    const k = tall ? 1 : 0.8, x0 = tall ? 60 : 48;
    // soft shade top and bottom, so the words read over any view
    const top = g.createLinearGradient(0, 0, 0, 300 * k); top.addColorStop(0, 'rgba(0,0,0,.5)'); top.addColorStop(1, 'rgba(0,0,0,0)'); g.fillStyle = top; g.fillRect(0, 0, S.W, 300 * k);
    const by = tall ? 1260 : 760, bot = g.createLinearGradient(0, by, 0, S.H); bot.addColorStop(0, 'rgba(0,0,0,0)'); bot.addColorStop(1, 'rgba(0,0,0,.6)'); g.fillStyle = bot; g.fillRect(0, by, S.W, S.H - by);
    // The PromoCat wordmark, as on the player, small in the corner (no cat)
    if (logo()) {
      const fs = Math.round(40 * k), ty = Math.round((tall ? 130 : 100) * k);
      g.textBaseline = 'alphabetic'; g.font = `400 ${fs}px Righteous, Inter, sans-serif`;
      g.save(); g.shadowColor = col.a; g.shadowBlur = 10 * k; g.fillStyle = col.a; g.fillText('PromoCat', x0, ty);
      g.font = `400 ${Math.round(16 * k)}px Righteous, Inter, sans-serif`; g.globalAlpha = 0.9; g.fillText('The', x0 - 3 * k, ty - fs * 0.86); g.restore();
    }
    // title and artist: small and quiet, low on the left, like a reel's caption
    g.save(); g.shadowColor = 'rgba(0,0,0,.6)'; g.shadowBlur = 8; g.textBaseline = 'alphabetic';
    const ly = tall ? 1560 : 978, mw = tall ? 820 : 900;
    // any line may be left empty
    const tag = vmTag(V.capTag), lines = [
      V.capT.trim() && [V.capT.trim(), `600 ${tall ? 42 : 34}px Inter, sans-serif`, '#fff'],
      V.capA.trim() && [V.capA.trim(), `400 ${tall ? 34 : 28}px Inter, sans-serif`, 'rgba(255,255,255,.72)'],
      tag && [tag, `600 ${tall ? 30 : 25}px Inter, sans-serif`, col.a],
    ].filter(Boolean), gap = tall ? 50 : 40;
    let yy = tall ? ly : 1036 - gap * Math.max(0, lines.length - 1);
    for (const [txt, font, c] of lines) { g.fillStyle = c; g.font = font; g.fillText(wrap(g, txt, mw, 1)[0], x0, yy); yy += gap; }
    g.restore();
    V.layer = { bg: c, top: o }; V.layerKey = key;
    return V.layer;
  }
  function panel() { const S = SHAPES[V.shape]; return { x: 0, y: 0, w: S.W, h: S.H }; }
  function rr(g, x, y, w, h, r) { g.beginPath(); if (g.roundRect) g.roundRect(x, y, w, h, r); else g.rect(x, y, w, h); }
  function wrap(g, text, max, lines) {
    const words = String(text).split(/\s+/), out = []; let cur = '';
    for (const w of words) { const n = cur ? cur + ' ' + w : w; if (g.measureText(n).width <= max || !cur) cur = n; else { out.push(cur); cur = w; } }
    if (cur) out.push(cur);
    if (out.length > lines) { out.length = lines; out[lines - 1] += '…'; }
    return out.map(l => { if (g.measureText(l).width <= max) return l; while (l.length > 1 && g.measureText(l + '…').width > max) l = l.slice(0, -1); return l + '…'; });
  }
  let _vcv = null;
  function frame(g, t, dt) {
    const S = SHAPES[V.shape], P = panel(), col = vizColors(), pcm = V.pcm, tall = V.shape === 'tall';
    const Ly = layer();
    g.drawImage(Ly.bg, 0, 0);
    if (!_vcv) _vcv = document.createElement('canvas');
    if (_vcv.width !== P.w || _vcv.height !== P.h) { _vcv.width = P.w; _vcv.height = P.h; }
    const vg = _vcv.getContext('2d'), dpr = P.w / 380, center = Math.floor(t * pcm.sr);
    vg.clearRect(0, 0, P.w, P.h);
    window._vizTrackFor = V.t;
    if (V.view === 'cover' && V.cover) Object.assign(_cover, { url: V.t.artUrl, img: V.cover, ok: true, blurFor: _cover.url === V.t.artUrl ? _cover.blurFor : '', blur: _cover.url === V.t.artUrl ? _cover.blur : null });
    try {
      if (V.view === 'spectrum') vizSpectrum(vg, P.w, P.h, dpr, dt, pcm, center, col);
      else if (V.view === 'scope') vizScope(vg, P.w, P.h, dpr, pcm, center, col);
      else if (V.view === 'xy') vizXY(vg, P.w, P.h, dpr, pcm, center, col);
      else if (V.view === 'dance') vizDancer(vg, P.w, P.h, dpr, dt, pcm, center, col, t);
      else if (V.view === 'cover') vizCover(vg, P.w, P.h, dpr, dt, pcm, center, col);
    } finally { window._vizTrackFor = null; }
    g.drawImage(_vcv, P.x, P.y); g.drawImage(Ly.top, 0, 0);
  }
  // the still in the dialog: a few frames in, so the views have settled
  function stillFrame() {
    if (!V.vc || !V.pcm) return;
    const g = V.vc.getContext('2d'), t0 = V.start + 0.6;
    for (let i = 8; i >= 0; i--) frame(g, t0 - i / FPS, 1 / FPS);
  }

  // the app's player, paused the way its own pause button does it (so its controls agree)
  function pausePlayer() { try { if (typeof isPlaying !== 'undefined' && isPlaying) pauseTrack(); else if (!audio.paused) audio.pause(); } catch (e) {} }
  // the preview never plays on in the background (Home, switching apps, locking the phone)
  document.addEventListener('visibilitychange', () => { if (document.hidden) stopPreview(); });
  window.addEventListener('pagehide', () => stopPreview(false));
  // ── the preview: the clip's sound from the decoded track, the frames drawn as it plays ──
  function startPreview() {
    stopPreview(); if (!V.buf || !V.vc) return;
    pausePlayer();
    const AC = window.AudioContext || window.webkitAudioContext, ac = new AC(), src = ac.createBufferSource(), gn = ac.createGain();
    src.buffer = V.buf; src.connect(gn); gn.connect(ac.destination); gn.gain.value = volume;
    const len = Math.min(V.len, V.dur - V.start), t0 = ac.currentTime + 0.05;
    src.start(t0, V.start, len);
    const P = V.prev = { ac, src, raf: 0, last: 0 };
    window._vidBusy = true;
    src.onended = () => { if (V.prev === P) stopPreview(); };
    const tick = now => {
      if (V.prev !== P || !V.vc) return;
      const dt = P.last ? Math.min(0.1, (now - P.last) / 1000) : 1 / FPS; P.last = now;
      const pt = V.start + Math.max(0, ac.currentTime - t0);
      frame(V.vc.getContext('2d'), pt, dt); tlShow(Math.min(pt, V.start + tlLen()));
      P.raf = requestAnimationFrame(tick);
    };
    P.raf = requestAnimationFrame(tick);
    render();
  }
  function stopPreview(redraw = true) {
    const P = V.prev; if (!P) return;
    V.prev = null; cancelAnimationFrame(P.raf);
    try { P.src.stop(); } catch (e) {}
    P.ac.close().catch(() => {});
    window._vidBusy = false;
    if (redraw && document.getElementById('vid-mk')?.classList.contains('open')) render();
  }

  // ── making the video ──
  // the clip's sound: cut, with a short fade in and a longer fade out, at 48 kHz (what AAC encoders take)
  async function clipAudio(len) {
    const SR = 48000, n = Math.round(len * SR), oc = new OfflineAudioContext(2, n, SR);
    const src = oc.createBufferSource(), gn = oc.createGain();
    src.buffer = V.buf; src.connect(gn); gn.connect(oc.destination);
    gn.gain.setValueAtTime(0, 0); gn.gain.linearRampToValueAtTime(1, 0.25);
    gn.gain.setValueAtTime(1, Math.max(0.3, len - 1.6)); gn.gain.linearRampToValueAtTime(0, len);
    src.start(0, V.start, len);
    return oc.startRendering();
  }
  async function pickCodecs(S) {
    if (!window.VideoEncoder || !window.AudioEncoder || !window.VideoFrame || !window.AudioData) return null;
    let video = null;
    for (const codec of ['avc1.640028', 'avc1.4d0028', 'avc1.42e028']) {
      const c = { codec, width: S.W, height: S.H, bitrate: S.bps, framerate: FPS, avc: { format: 'avc' } };
      try { if ((await VideoEncoder.isConfigSupported(c)).supported) { video = c; break; } } catch (e) {}
    }
    if (!video) return null;
    let audioC = null, kind = '';
    for (const [codec, k] of [['mp4a.40.2', 'aac'], ['opus', 'opus']]) {
      const c = { codec, sampleRate: 48000, numberOfChannels: 2, bitrate: 192000 };
      try { if ((await AudioEncoder.isConfigSupported(c)).supported) { audioC = c; kind = k; break; } } catch (e) {}
    }
    return audioC ? { video, audio: audioC, kind } : null;
  }
  async function loadMuxer() {
    if (window.Mp4Muxer) return;
    await new Promise((ok, bad) => { const s = document.createElement('script'); s.src = '/vendor/mp4-muxer.js'; s.onload = ok; s.onerror = () => bad(new Error('muxer')); document.head.append(s); });
  }
  async function make() {
    if (V.len > maxLen()) V.len = maxLen();
    stopPreview(false);
    pausePlayer();
    const S = SHAPES[V.shape], len = Math.min(V.len, V.dur - V.start), seq = V.seq;
    Object.assign(V, { stage: 'make', pct: 0, err: '', cancel: false, realtime: false });
    render();
    window._vidBusy = true;
    try {
      await warmDancer();
      const sound = await clipAudio(len);
      const codecs = await pickCodecs(S);
      if (codecs) { await loadMuxer(); V.blob = await encode(S, len, sound, codecs); }
      else { V.realtime = true; render(); V.blob = await record(S, len, sound); }
      if (seq !== V.seq) return;
      if (!V.blob) { V.stage = 'setup'; render(); return; }   // cancelled
      V.blobUrl = URL.createObjectURL(V.blob); V.posted = ''; V.stage = 'done';
    } catch (e) {
      if (seq !== V.seq) return;
      console.warn('video', e);
      V.stage = 'setup'; V.err = 'Couldn’t make the video on this device. Try again, or try another browser.';
    } finally { window._vidBusy = false; }
    render();
  }
  async function encode(S, len, sound, C) {
    const target = new Mp4Muxer.ArrayBufferTarget();
    const mux = new Mp4Muxer.Muxer({ target, fastStart: 'in-memory', firstTimestampBehavior: 'offset',
      video: { codec: 'avc', width: S.W, height: S.H, frameRate: FPS }, audio: { codec: C.kind, numberOfChannels: 2, sampleRate: 48000 } });
    let fail = null;
    const ve = new VideoEncoder({ output: (ch, meta) => mux.addVideoChunk(ch, meta), error: e => { fail = e; } });
    const ae = new AudioEncoder({ output: (ch, meta) => mux.addAudioChunk(ch, meta), error: e => { fail = e; } });
    ve.configure(C.video); ae.configure(C.audio);
    // the sound first: quick
    const L = sound.getChannelData(0), R = sound.getChannelData(1), N = sound.length, step = 4800;
    for (let a = 0; a < N; a += step) {
      const n = Math.min(step, N - a), d = new Float32Array(n * 2); d.set(L.subarray(a, a + n), 0); d.set(R.subarray(a, a + n), n);
      const ad = new AudioData({ format: 'f32-planar', sampleRate: 48000, numberOfFrames: n, numberOfChannels: 2, timestamp: Math.round(a / 48000 * 1e6), data: d });
      ae.encode(ad); ad.close();
    }
    // then the pictures, one frame at a time
    const cv = document.createElement('canvas'); cv.width = S.W; cv.height = S.H;
    const g = cv.getContext('2d', { alpha: false }), nf = Math.round(len * FPS);
    for (let i = 8; i > 0; i--) frame(g, V.start - i / FPS, 1 / FPS);   // let the views settle on the first moment
    for (let i = 0; i < nf; i++) {
      if (V.cancel) { ve.close(); ae.close(); return null; }
      if (fail) throw fail;
      frame(g, V.start + i / FPS, 1 / FPS);
      const vf = new VideoFrame(cv, { timestamp: Math.round(i * 1e6 / FPS), duration: Math.round(1e6 / FPS) });
      ve.encode(vf, { keyFrame: i % (FPS * 2) === 0 }); vf.close();
      while (ve.encodeQueueSize > 4) await sleep(1);
      if (i % 6 === 0) { V.pct = i / nf * 97; paintProgress(); if (V.vc && i % 12 === 0) V.vc.getContext('2d').drawImage(cv, 0, 0); await sleep(0); }
    }
    await ve.flush(); await ae.flush();
    if (fail) throw fail;
    ve.close(); ae.close();
    mux.finalize();
    V.pct = 100;
    return new Blob([target.buffer], { type: 'video/mp4' });
  }
  // where WebCodecs can't: play the clip into a recorder in real time (silently), drawing as it goes
  async function record(S, len, sound) {
    const types = ['video/mp4;codecs=avc1.640028,mp4a.40.2', 'video/mp4;codecs=avc1,mp4a.40.2', 'video/mp4', 'video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm'];
    const type = types.find(x => window.MediaRecorder?.isTypeSupported?.(x));
    if (!type || !HTMLCanvasElement.prototype.captureStream) throw new Error('no recorder');
    const cv = document.createElement('canvas'); cv.width = S.W; cv.height = S.H;
    const g = cv.getContext('2d', { alpha: false });
    frame(g, V.start, 1 / FPS);
    const AC = window.AudioContext || window.webkitAudioContext, ac = new AC(), dest = ac.createMediaStreamDestination(), src = ac.createBufferSource();
    src.buffer = sound; src.connect(dest);
    const stream = new MediaStream([...cv.captureStream(FPS).getVideoTracks(), ...dest.stream.getAudioTracks()]);
    const rec = new MediaRecorder(stream, { mimeType: type, videoBitsPerSecond: S.bps, audioBitsPerSecond: 192000 }), parts = [];
    rec.ondataavailable = e => { if (e.data.size) parts.push(e.data); };
    const stopped = new Promise(r => rec.onstop = r);
    await ac.resume();
    rec.start(1000);
    const t0 = ac.currentTime + 0.1; src.start(t0);
    let last = 0;
    await new Promise(done => {
      const tick = now => {
        const el = ac.currentTime - t0;
        if (V.cancel || el >= len) { done(); return; }
        frame(g, V.start + Math.max(0, el), last ? Math.min(0.1, (now - last) / 1000) : 1 / FPS); last = now;
        V.pct = Math.max(0, el / len * 100); paintProgress();
        if (V.vc) V.vc.getContext('2d').drawImage(cv, 0, 0);
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
    rec.stop(); await stopped; try { src.stop(); } catch (e) {} ac.close().catch(() => {});
    stream.getTracks().forEach(x => x.stop());
    return V.cancel ? null : new Blob(parts, { type: type.split(';')[0] });
  }
  function paintProgress() {
    const b = $('.vm-bar'); if (!b) return;
    b.setAttribute('aria-valuenow', String(Math.round(V.pct))); b.querySelector('i').style.width = V.pct + '%';
    const p = b.parentElement.querySelector('.vm-note'); if (p) p.textContent = (V.realtime ? 'Recording in real time on this device: about ' + tlen(tlLen()) + '. ' : 'Making your video… ') + Math.round(V.pct) + '%';
  }

  window.PromoCatVideo = { open, close, _V: V };
})();
