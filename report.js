// PromoCat: report illegal or stolen material. Used by the app, the link player and public artist pages.
// pcReport({ kind: 'link'|'page'|'track', target, name, tracks: [{ title, artist }], track, token, extra })
(function () {
  const API = 'https://api.thepromocat.com';
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const css = `
.pcr-back { position: fixed; inset: 0; z-index: 99999; display: grid; place-items: center; padding: 16px; background: rgba(0,0,0,.66); }
.pcr { width: min(460px, 100%); max-height: calc(100dvh - 32px); overflow-y: auto; padding: 22px; border-radius: 16px; background: #1a1e1d; color: #f1f4f2;
  font: 15px/1.5 Inter, system-ui, sans-serif; box-shadow: 0 20px 60px rgba(0,0,0,.6); text-align: left; }
.pcr h2 { margin: 0 0 4px; font-size: 20px; } .pcr p { margin: 0 0 14px; color: #a5aea9; font-size: 14px; }
.pcr label { display: block; margin: 12px 0 6px; font-weight: 600; font-size: 14px; }
.pcr select, .pcr textarea, .pcr input[type=email] { width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #4a534f; border-radius: 10px;
  background: #0d100f; color: #f1f4f2; font: inherit; }
.pcr textarea { min-height: 84px; resize: vertical; }
.pcr .opt { display: flex; gap: 10px; align-items: flex-start; margin: 6px 0; font-weight: 400; cursor: pointer; } .pcr .opt input { margin-top: 4px; }
.pcr .opt small { display: block; color: #a5aea9; font-size: 13px; }
.pcr .acts { display: flex; gap: 10px; justify-content: flex-end; margin-top: 18px; }
.pcr button { min-height: 42px; padding: 0 18px; border: 1px solid #5b6560; border-radius: 99px; background: none; color: inherit; font: 600 14px/1 inherit; font-family: inherit; cursor: pointer; }
.pcr button.go { border-color: #ff8a7a; background: #ff8a7a; color: #1a0703; } .pcr button:disabled { opacity: .5; cursor: default; }
.pcr .err { color: #ffb4a8; margin: 10px 0 0; font-size: 14px; }
.pcr :focus-visible { outline: 2px solid #3ddc84; outline-offset: 2px; }`;
  let styled = false;
  window.pcReport = function (o) {
    if (!styled) { const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st); styled = true; }
    const back = document.createElement('div');
    back.className = 'pcr-back';
    const tracks = o.tracks || [];
    const whole = o.kind === 'page' ? 'The whole page' : 'The whole link';
    back.innerHTML = `<div class="pcr" role="dialog" aria-modal="true" aria-labelledby="pcr-h">
      <h2 id="pcr-h">Report</h2>
      <p>${o.kind === 'post' ? 'Tell PromoCat about a forum post that’s abusive, spam, illegal, or shares music without permission. We review every report.' : o.kind === 'page' ? 'Tell PromoCat about a page that’s pretending to be someone, or shares music that’s stolen or illegal. We review every report.' : 'Tell PromoCat about music that’s stolen, shared without permission, or illegal. We review every report.'}</p>
      ${o.kind !== 'track' && tracks.length ? `<label for="pcr-what">What’s wrong?</label>
        <select id="pcr-what"><option value="">${whole}${o.name ? ': ' + esc(o.name) : ''}</option>
        ${tracks.map((t, i) => `<option value="${i}"${String(o.track) === String(i) ? ' selected' : ''}>${esc(t.title || 'Untitled')}${t.artist ? ' · ' + esc(t.artist) : ''}</option>`).join('')}</select>`
        : `<p style="margin:0;color:#f1f4f2"><b>${esc(o.name || '')}</b></p>`}
      <label>Why?</label>
      <label class="opt"><input type="radio" name="pcr-why" value="stolen"><span>Stolen, or shared without permission<small>Someone else’s music, or yours, shared without the rights holder’s OK</small></span></label>
      ${o.kind === 'post' ? '<label class="opt"><input type="radio" name="pcr-why" value="abuse"><span>Abusive or harassing</span></label><label class="opt"><input type="radio" name="pcr-why" value="spam"><span>Spam</span></label>' : ''}${o.kind === 'page' ? '<label class="opt"><input type="radio" name="pcr-why" value="fake"><span>Pretending to be me or someone else<small>A page using an artist’s or label’s name without being them</small></span></label>' : ''}<label class="opt"><input type="radio" name="pcr-why" value="illegal"><span>Illegal content</span></label>
      <label class="opt"><input type="radio" name="pcr-why" value="other"><span>Something else</span></label>
      <label class="opt"${o.kind === 'post' ? ' hidden' : ''}><input type="checkbox" id="pcr-holder"><span>I own the rights to this music, or act for whoever does</span></label>
      <label for="pcr-more">Details <small style="font-weight:400;color:#a5aea9">(optional)</small></label>
      <textarea id="pcr-more" maxlength="1500" placeholder="e.g. where the original was released, and by whom"></textarea>
      ${o.token ? '' : `<label for="pcr-email">Your email <small style="font-weight:400;color:#a5aea9">(optional, so we can reply)</small></label>
      <input type="email" id="pcr-email" maxlength="120" autocomplete="email">`}
      <p class="err" id="pcr-err" role="alert" hidden></p>
      <div class="acts"><button type="button" id="pcr-no">Cancel</button><button type="button" class="go" id="pcr-go">Send report</button></div>
    </div>`;
    document.body.appendChild(back);
    const $ = id => back.querySelector('#' + id), last = document.activeElement;
    const close = () => { back.remove(); document.removeEventListener('keydown', key); last && last.focus && last.focus(); };
    const key = e => { if (e.key === 'Escape') close(); };
    document.addEventListener('keydown', key);
    back.addEventListener('click', e => { if (e.target === back) close(); });
    $('pcr-no').onclick = close;
    back.querySelector('input[name=pcr-why]').focus();
    $('pcr-go').onclick = async () => {
      const why = back.querySelector('input[name=pcr-why]:checked'), err = $('pcr-err');
      if (!why) { err.textContent = 'Pick a reason.'; err.hidden = false; return; }
      $('pcr-go').disabled = true; err.hidden = true;
      const body = { kind: o.kind, target: o.target, reason: why.value, details: $('pcr-more').value.trim(), holder: $('pcr-holder').checked,
        email: $('pcr-email') ? $('pcr-email').value.trim() : '', ...(o.extra || {}) };
      if ($('pcr-what')) body.track = $('pcr-what').value;
      let r, d = {};
      try { r = await fetch(API + '/report', { method: 'POST', headers: { 'Content-Type': 'application/json', ...(o.token ? { Authorization: 'Bearer ' + o.token } : {}) }, body: JSON.stringify(body) }); d = await r.json(); }
      catch (e) { r = null; }
      if (!r || !r.ok) { err.textContent = d.error || 'That didn’t send. Check your connection and try again.'; err.hidden = false; $('pcr-go').disabled = false; return; }
      back.querySelector('.pcr').innerHTML = `<h2 id="pcr-h">Thanks</h2><p>PromoCat will look at it${o.token ? ' and let you know what we decide' : body.email ? ' and email you if we need more' : ''}.</p>
        <div class="acts"><button type="button" class="go" id="pcr-ok">Done</button></div>`;
      $('pcr-ok').onclick = close; $('pcr-ok').focus();
    };
  };
})();
