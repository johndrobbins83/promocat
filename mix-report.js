/*
 * PromoCat mix report — reads a decoded track and lists what may need a look:
 * loudness and peaks, tonal balance, stereo and mono, how the sections build, and
 * technical slips. Runs in a Web Worker (and in Node, for tests). Nothing is uploaded.
 *
 *   in:  { id, L, R, sampleRate, genre, lossless }   (Float32Arrays, 44.1 kHz from the app's decode)
 *   out: { id, ok, report }
 *
 * Every finding is a measurement with a plain reading. Tonal balance is compared with
 * typical mixes (Pestana et al., "Spectral Characteristics of Popular Commercial Recordings
 * 1950-2010", AES 135, 2013: 772 chart hits) or with a track the user picks; it is only ever
 * "worth a check", never an error: taste and genre decide.
 */
(function (root) {
  'use strict';
  if (!root.PromoCatAnalysis && typeof importScripts === 'function') importScripts('/audio-analysis.js');   // in the worker
  const A = root.PromoCatAnalysis || (typeof require === 'function' ? require('./audio-analysis.js') : null);
  const VERSION = 2;

  // ── octave bands ──
  const BANDS = [31.5, 63, 125, 250, 500, 1000, 2000, 4000, 8000, 16000];
  const BAND_NAME = ['Sub', 'Low bass', 'Bass', 'Low mids', 'Mids', 'Centre mids', 'Upper mids', 'Presence', 'Brilliance', 'Air'];
  const BAND_WHAT = ['sub bass, the weight of the kick', 'bass and the kick', 'the body of the bass and kick', 'warmth, or mud',
    'the body of vocals and instruments', 'the core of vocals and leads', 'vocal clarity and bite', 'attack, clarity, harshness',
    'hats, cymbals, sibilance', 'air and sparkle'];
  // Octave-band energy relative to the 1 kHz octave, dB. From the paper's average spectrum (per-bin level falling
  // about 5 dB an octave from 100 Hz to 4 kHz, steeper above, low cut near 60 Hz) turned into octave energy, and
  // its genre findings: electronic and hip-hop reach much lower and are brighter; jazz and folk duller. Approximate.
  const CURVES = {
    club:     { name: 'electronic and hip-hop', v: [-9, 2, 4, 2, 1, 0, -1, -3, -5, -15] },
    band:     { name: 'pop, rock and R&B',      v: [-16, -2, 3, 3, 2, 0, -1, -3, -6, -18] },
    acoustic: { name: 'acoustic and ambient',   v: [-20, -5, 1, 3, 2, 0, -2, -5, -9, -24] },
  };
  const TOL = [9, 6, 6, 6, 6, 6, 6, 6, 7, 9];
  // Bands are read against the mix's own average from 125 Hz to 8 kHz (one thin band can't throw the rest off),
  // so the curves are moved to the same footing
  const midMean = v => { let e = 0; for (let i = 2; i <= 8; i++) e += Math.pow(10, v[i] / 10); return 10 * Math.log10(e / 7); };
  for (const c of Object.values(CURVES)) { const m = midMean(c.v); c.v = c.v.map(x => Math.round((x - m) * 10) / 10); }
  function family(genre) {
    const g = String(genre || '').toLowerCase();
    if (/house|techno|trance|edm|dnb|drum|bass|dubstep|garage|grime|hip|rap|trap|drill|breaks|electro|disco|dance|jungle|footwork|club|hardstyle|hardcore|future|afro|amapiano|reggaeton|dancehall/.test(g)) return 'club';
    if (/ambient|downtempo|chill|lo-?fi|jazz|folk|classical|acoustic|piano|soundtrack|score|new age|singer/.test(g)) return 'acoustic';
    return 'band';
  }

  // ── helpers ──
  const db = v => 10 * Math.log10(Math.max(v, 1e-20));
  const r1 = v => v == null || !isFinite(v) ? null : Math.round(v * 10) / 10;
  function biquad(x, c) {
    const y = new Float32Array(x.length);
    let x1 = 0, x2 = 0, y1 = 0, y2 = 0;
    for (let i = 0; i < x.length; i++) {
      const v = x[i], o = c.b0 * v + c.b1 * x1 + c.b2 * x2 - c.a1 * y1 - c.a2 * y2;
      x2 = x1; x1 = v; y2 = y1; y1 = o; y[i] = o;
    }
    return y;
  }
  function fft(re, im) {   // radix-2, in place
    const n = re.length;
    for (let i = 1, j = 0; i < n; i++) {
      let bit = n >> 1;
      for (; j & bit; bit >>= 1) j ^= bit;
      j ^= bit;
      if (i < j) { let t = re[i]; re[i] = re[j]; re[j] = t; t = im[i]; im[i] = im[j]; im[j] = t; }
    }
    for (let len = 2; len <= n; len <<= 1) {
      const ang = -2 * Math.PI / len, wr = Math.cos(ang), wi = Math.sin(ang), half = len >> 1;
      for (let i = 0; i < n; i += len) {
        let cr = 1, ci = 0;
        for (let k = 0; k < half; k++) {
          const a = i + k, b = a + half, tr = re[b] * cr - im[b] * ci, ti = re[b] * ci + im[b] * cr;
          re[b] = re[a] - tr; im[b] = im[a] - ti; re[a] += tr; im[a] += ti;
          const t = cr * wr - ci * wi; ci = cr * wi + ci * wr; cr = t;
        }
      }
    }
  }
  // events closer than `gap` seconds become one: [{ t, end, v }]
  function merge(list, gap) {
    const out = [];
    for (const e of list) {
      const last = out[out.length - 1];
      if (last && e.t - last.end <= gap) { last.end = Math.max(last.end, e.t); last.v = Math.max(last.v, e.v); last.n++; }
      else out.push({ t: e.t, end: e.t, v: e.v, n: 1 });
    }
    return out;
  }
  const clock = s => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
  const times = (ev, max = 6) => ev.slice(0, max).map(e => r1(e.t));

  function analyse({ L, R, sampleRate: sr, genre, lossless }) {
    R = R || L;
    const n = L.length, dur = n / sr, fam = family(genre), items = [];
    const add = (sev, area, title, detail, at) => items.push({ sev, area, title, detail: detail || '', at: at || [] });
    let same = true; for (let i = 0; i < n; i += 7) if (L[i] !== R[i]) { same = false; break; }

    // ── loudness ──
    const loud = A.loudness(same ? [L] : [L, R], sr), tp = A.truePeak(same ? [L] : [L, R]);
    const lufs = loud.lufs, lra = loud.lra, tpk = tp.truePeak, spk = tp.samplePeak, plr = lufs != null && isFinite(tpk) ? tpk - lufs : null;

    // short-term loudness (3 s) every half second, for the chart and the sections
    const [k1, k2] = A.kWeightingCoeffs(sr), step = Math.round(sr * 0.1), ns = Math.floor(n / step), pw = new Float64Array(ns);
    for (const ch of same ? [L, L] : [L, R]) {
      const f = biquad(biquad(ch, k1), k2);
      for (let s = 0; s < ns; s++) { let a = 0; for (let i = s * step, e = i + step; i < e; i++) a += f[i] * f[i]; pw[s] += a / step; }
    }
    const curve = [];
    for (let s = 0; s + 30 <= ns; s += 5) { let p = 0; for (let k = 0; k < 30; k++) p += pw[s + k]; curve.push(r1(Math.max(-60, -0.691 + db(p / 30)))); }
    const cT0 = 1.5, cDt = 0.5;   // curve[i] is the 3 s ending at cT0 + 1.5 + i·0.5, centred at cT0 + i·0.5

    // ── peaks: clipped runs, samples over full scale, and overs between samples ──
    const clipEv = [], overEv = [], ispEv = [];
    {
      const T = 12, phases = [];   // the same 4× interpolator as the track analysis
      const taps = 48, mid = (taps - 1) / 2, h = [];
      for (let i = 0; i < taps; i++) { const m = i - mid, x = Math.PI * m / 4; h.push((Math.abs(m) < 1e-9 ? 1 : Math.sin(x) / x) * 0.5 * (1 - Math.cos(2 * Math.PI * (i + 0.5) / taps))); }
      for (let p = 0; p < 4; p++) { const a = []; let t = 0; for (let i = p; i < taps; i += 4) { a.push(h[i]); t += h[i]; } phases.push(a.map(v => v / t)); }
      for (const ch of same ? [L] : [L, R]) {
        let run = 0;
        for (let i = 0; i < n; i++) {
          const a = ch[i] < 0 ? -ch[i] : ch[i];
          if (a >= 0.9995) { if (++run === 3) clipEv.push({ t: i / sr, v: 20 * Math.log10(a) }); } else run = 0;
          if (a > 1.0006) overEv.push({ t: i / sr, v: 20 * Math.log10(a) });
          if (a > 0.89 && i >= T) {   // only next to big samples can the wave rise past full scale between them
            for (let p = 1; p < 4; p++) { const q = phases[p]; let acc = 0; for (let k = 0; k < T; k++) acc += q[k] * ch[i - k]; if (acc < 0) acc = -acc; if (acc > 1.0006) { ispEv.push({ t: (i - 6) / sr, v: 20 * Math.log10(acc) }); break; } }
          }
        }
      }
      for (const e of [clipEv, overEv, ispEv]) e.sort((a, b) => a.t - b.t);
    }
    const clips = merge(clipEv, 0.5), overs = merge(overEv, 0.5), isps = merge(ispEv, 0.5);

    // ── spectrum, stereo, by frame (4096 samples, as the paper) ──
    const N = 4096, half = N / 2, win = new Float32Array(N);
    for (let i = 0; i < N; i++) win[i] = 0.5 - 0.5 * Math.cos(2 * Math.PI * i / (N - 1));
    const PA = new Float64Array(half), PM = new Float64Array(half), PS = new Float64Array(half), PL = new Float64Array(half), PR = new Float64Array(half), PX = new Float64Array(half);
    const re = new Float32Array(N), im = new Float32Array(N), frames = Math.floor(n / N);
    let fMax = 0; const fPow = new Float32Array(frames);
    for (let f = 0; f < frames; f++) { let a = 0; for (let i = f * N, e = i + N; i < e; i += 4) a += L[i] * L[i] + R[i] * R[i]; fPow[f] = a; if (a > fMax) fMax = a; }
    let used = 0;
    const phaseEv = [];
    for (let f = 0; f < frames; f++) {
      if (fPow[f] < fMax * 1e-3 || fPow[f] < 1e-4) continue;   // skip silence and quiet tails (30 dB under the loudest)
      used++;
      // two real signals in one transform: L in the real part, R in the imaginary
      let lr = 0, ll = 0, rr = 0;
      for (let i = 0; i < N; i++) { const l = L[f * N + i], r = R[f * N + i]; re[i] = l * win[i]; im[i] = r * win[i]; lr += l * r; ll += l * l; rr += r * r; }
      if (!same && fPow[f] > fMax * 0.01 && ll > 0 && rr > 0 && lr / Math.sqrt(ll * rr) < -0.3) phaseEv.push({ t: (f * N + half) / sr, v: lr / Math.sqrt(ll * rr) });
      fft(re, im);
      for (let k = 1; k < half; k++) {
        const ar = re[k], ai = im[k], br = re[N - k], bi = im[N - k];
        const xr = (ar + br) / 2, xi = (ai - bi) / 2, yr = (ai + bi) / 2, yi = (br - ar) / 2;   // L = (Z[k] + conj Z[N-k]) / 2, R = (Z[k] - conj Z[N-k]) / 2i
        const mr = (xr + yr) / 2, mi = (xi + yi) / 2, sr_ = (xr - yr) / 2, si = (xi - yi) / 2;
        const pl = xr * xr + xi * xi, pr = yr * yr + yi * yi;
        PL[k] += pl; PR[k] += pr; PX[k] += xr * yr + xi * yi; PA[k] += (pl + pr) / 2;
        PM[k] += mr * mr + mi * mi; PS[k] += sr_ * sr_ + si * si;
      }
    }
    const hz = k => k * sr / N, bin = f => Math.max(1, Math.min(half - 1, Math.round(f * N / sr)));
    const sum = (P, a, b) => { let s = 0; for (let k = bin(a); k < bin(b); k++) s += P[k]; return s; };
    const bandE = BANDS.map(fc => sum(PA, fc / Math.SQRT2, fc * Math.SQRT2));   // both channels' power: a flipped side can't hide a band
    let refE = 0; for (let i = 2; i <= 8; i++) refE += bandE[i]; refE = refE / 7 || 1e-20;
    const bands = bandE.map(e => r1(db(e / refE)));
    const corrOf = (a, b) => { const x = sum(PX, a, b), l = sum(PL, a, b), r = sum(PR, a, b); return l > 0 && r > 0 ? x / Math.sqrt(l * r) : 1; };
    const corr = corrOf(20, 20000), corrLow = corrOf(30, 150), corrMid = corrOf(150, 2000), corrHigh = corrOf(2000, 16000);
    const sideLow = db(sum(PS, 30, 150) / Math.max(1e-20, sum(PM, 30, 150)));
    const pAll = sum(PL, 20, 20000) + sum(PR, 20, 20000), monoLoss = db(sum(PM, 20, 20000) / Math.max(1e-20, pAll / 2));
    const balance = db(sum(PL, 20, 20000) / Math.max(1e-20, sum(PR, 20, 20000)));

    // a "lossless" file whose highs stop dead around 16-19 kHz was made from an MP3 or similar
    let cutoff = null;
    if (lossless && sr >= 40000 && used > 10) {
      const lvl = (a, b) => db(sum(PA, a, b) / Math.max(1, bin(b) - bin(a)));
      const base = lvl(11000, 14000), top = lvl(20500, 21500);
      if (base - db(PA.reduce((a, b) => Math.max(a, b), 0)) > -80) {
        for (let f = 14500; f <= 20000; f += 250) {
          if (lvl(f, f + 250) < base - 30 && lvl(f + 250, f + 1000) < base - 30 && top < base - 30) { cutoff = f; break; }
        }
      }
    }

    // ── silence, clicks at the ends, DC ──
    const thr = 0.001;
    let first = 0; while (first < n && Math.abs(L[first]) < thr && Math.abs(R[first]) < thr) first++;
    let last = n - 1; while (last > first && Math.abs(L[last]) < thr && Math.abs(R[last]) < thr) last--;
    const lead = first / sr, trail = (n - 1 - last) / sr;
    const edge = (a, b) => { let m = 0; for (let i = Math.max(0, a); i < Math.min(n, b); i++) m = Math.max(m, Math.abs(L[i]), Math.abs(R[i])); return m; };
    const hardStart = first < sr * 0.003 && edge(0, Math.round(sr * 0.002)) > 0.1;
    const hardEnd = n - 1 - last < sr * 0.003 && edge(n - Math.round(sr * 0.002), n) > 0.05;
    // DC: off centre the same way in every quarter (heavy sub bass can lean one way for a few seconds)
    let dc = Infinity, sgn = 0;
    for (const ch of same ? [L] : [L, R]) for (let q = 0; q < 4; q++) {
      let a = 0; const s0 = Math.floor(q * n / 4), s1 = Math.floor((q + 1) * n / 4); for (let i = s0; i < s1; i++) a += ch[i]; a /= Math.max(1, s1 - s0);
      if (sgn && Math.sign(a) !== sgn) { dc = 0; break; } sgn = Math.sign(a) || sgn; dc = Math.min(dc, Math.abs(a));
    }
    if (!isFinite(dc)) dc = 0;

    // ── sections: the loudest 16 s against the quietest stretch in the middle ──
    let loudest = null, quietest = null;
    if (curve.length > 40) {
      const w = 32, avg = i => { let s = 0; for (let k = i; k < i + w; k++) s += Math.pow(10, curve[k] / 10); return 10 * Math.log10(s / w); };
      for (let i = 0; i + w <= curve.length; i++) {
        const v = avg(i), t = cT0 + i * cDt;
        if (!loudest || v > loudest.v) loudest = { t, end: t + w * cDt, v };
        if (t > dur * 0.15 && t + w * cDt < dur * 0.85 && v > -45 && (!quietest || v < quietest.v)) quietest = { t, end: t + w * cDt, v };
      }
    }

    // ── what it means ──
    const club = fam === 'club', fl = CURVES[fam].name;
    // loudness
    if (lufs == null) add('info', 'loud', 'No loudness reading', 'The track is silent or too short to measure.');
    else {
      if (club && lufs < -14) add('check', 'loud', `Quiet for a club track: ${lufs.toFixed(1)} LUFS`, `Most club releases sit around -9 to -6 LUFS, so a DJ playing this next to them will need about ${Math.round(-8 - lufs)} dB more gain. Fine for a demo or a pre-master; for a release, master it louder or say it's unmastered.`);
      else if (!club && lufs < -16) add('check', 'loud', `Quiet: ${lufs.toFixed(1)} LUFS`, `Streaming turns quiet tracks up only as far as their peaks allow, so this may play quieter than others in a playlist.`);
      else add('ok', 'loud', `Loudness ${lufs.toFixed(1)} LUFS`, club ? 'In the range club tracks usually sit.' : 'A normal level for a release.');
      if (lufs > -6.5) add('check', 'loud', 'Very loud master', `Streaming services turn this down by about ${Math.round(lufs + 14)} dB to their -14 LUFS, so the extra loudness only costs punch there.`);
    }
    if (plr != null) {
      if (plr < 6) add('check', 'loud', `Very squashed: ${plr.toFixed(1)} dB peak-to-loudness`, 'Hits have almost no room above the body of the mix. If the drums feel flat, ease off the limiter or clipper.');
      else if (plr < 8) add('info', 'loud', `Loud and limited: ${plr.toFixed(1)} dB peak-to-loudness`, 'Typical of loud modern masters.');
      else add('ok', 'loud', `Punch kept: ${plr.toFixed(1)} dB peak-to-loudness`, 'Hits have room above the body of the mix.');
    }
    if (clips.length) add('issue', 'peak', `Clipping in ${clips.length} place${clips.length > 1 ? 's' : ''}`, 'Runs of samples stuck at full scale: the wave was cut flat, which you hear as crunch or distortion. Check the master bus and the export level.', times(clips));
    if (overs.length) add('issue', 'peak', `Samples over 0 dB in ${overs.length} place${overs.length > 1 ? 's' : ''}`, `The file holds samples up to ${'+' + Math.max(...overs.map(o => o.v)).toFixed(1)} dBFS. Many players and converters will clip them.`, times(overs));
    if (isFinite(tpk)) {
      if (tpk > 0) add('issue', 'peak', `True peak +${tpk.toFixed(1)} dBTP`, `The wave goes over full scale between samples${isps.length ? ` (${isps.length} place${isps.length > 1 ? 's' : ''})` : ''}. It can distort on playback and when streaming services encode it. Set the limiter's ceiling to -1 dBTP.`, times(isps));
      else if (tpk > -1) add('check', 'peak', `True peak ${tpk.toFixed(1)} dBTP`, 'Closer to 0 than streaming services ask (-1 dBTP). Fine for a club file; for streaming, a -1 ceiling is safer.');
      else add('ok', 'peak', `True peak ${tpk.toFixed(1)} dBTP`, 'Leaves room for encoding.');
    }
    // tonal balance (only "check")
    const target = CURVES[fam].v;
    const MORE = ['Can swamp the kick and eat headroom.', 'Can make the low end boom or swamp the kick.', 'Can sound boomy.', 'Often the cause of a muddy mix.', 'Can sound boxy.',
      'Can sound nasal or honky.', 'Can sound forward or shouty.', 'Can sound harsh or tiring.', 'Can sound sharp or sibilant.', 'Can sound hissy.'];
    const LESS = ['Little sub weight: check on big speakers or headphones.', 'The low end may feel thin.', 'The bass may lack body.', 'Can sound thin or cold.', 'Can sound hollow.',
      'Vocals and leads may lose body.', 'Vocals and leads may sit back in the mix.', 'Can sound dull or lack definition.', 'Hats and cymbals may sound soft.', 'Can sound closed in.'];
    const hzs = f => f < 1000 ? Math.round(f) + ' Hz' : (f / 1000).toFixed(f < 10000 ? 1 : 0) + ' kHz';
    // neighbouring bands that lean the same way are one finding
    const dev = bands.map((v, i) => v == null ? 0 : v - target[i]), off = dev.map((d, i) => Math.abs(d) > TOL[i] ? Math.sign(d) : 0), tonal = [];
    for (let i = 0; i < off.length;) {
      if (!off[i]) { i++; continue; }
      let j = i; while (j + 1 < off.length && off[j + 1] === off[i]) j++;
      let k = i; for (let q = i; q <= j; q++) if (Math.abs(dev[q]) > Math.abs(dev[k])) k = q;
      const up = off[i] > 0, d = dev[k], lo = BANDS[i] / Math.SQRT2, hi = BANDS[j] * Math.SQRT2;
      const what = i === j ? BAND_NAME[i].toLowerCase() : `${BAND_NAME[i].toLowerCase()} to ${BAND_NAME[j].toLowerCase()}`;
      tonal.push({ title: `${up ? 'More' : 'Less'} ${what} than typical (${i === j ? '' : 'up to '}${d > 0 ? '+' : ''}${d.toFixed(0)} dB)`,
        detail: `${hzs(lo)}–${hzs(hi)}: ${[...new Set([BAND_WHAT[i], BAND_WHAT[j]])].join('; ')}. ${(up ? MORE : LESS)[k]} Compared with typical ${fl} mixes.` });
      i = j + 1;
    }
    if (tonal.length) for (const t of tonal) add('check', 'tone', t.title, t.detail);
    else add('ok', 'tone', 'Tonal balance looks typical', `Every band is within the usual range for ${fl} mixes.`);
    // stereo
    if (same) add('info', 'stereo', 'Mono', 'Both channels are the same. Fine if that was the plan.');
    else {
      if (corr < 0) add('issue', 'stereo', 'Channels cancel each other', `Overall correlation ${corr.toFixed(2)}: one side may be flipped in polarity. In mono, much of the mix disappears.`, times(merge(phaseEv, 2)));
      else if (monoLoss < -3) add('check', 'stereo', `Loses ${(-monoLoss).toFixed(1)} dB in mono`, 'Wide or out-of-phase parts drop out when summed, as on club systems, phones and many speakers.', times(merge(phaseEv, 2)));
      else add('ok', 'stereo', 'Holds up in mono', `Loses ${(-monoLoss).toFixed(1)} dB summed to mono.`);
      if (phaseEv.length && corr >= 0) add('check', 'stereo', `Moments that cancel in mono (${merge(phaseEv, 2).length})`, 'Short stretches where the two sides work against each other: often a wide synth, a stereo effect or a sample.', times(merge(phaseEv, 2)));
      if (sideLow > -12 || corrLow < 0.7) add('check', 'stereo', 'Wide low end', `Below 150 Hz the sides carry a lot (correlation ${corrLow.toFixed(2)}). Club systems are mono in the bass: keep the sub and kick in the middle.`);
      else add('ok', 'stereo', 'Low end in the middle', 'Bass and kick stay centred, as club systems need.');
      if (Math.abs(balance) > 1.5) add('check', 'stereo', `Leans ${balance > 0 ? 'left' : 'right'} by ${Math.abs(balance).toFixed(1)} dB`, 'One side is louder overall. Check the panning of the main parts.');
      if (corrHigh > 0.97 && corrMid > 0.97) add('info', 'stereo', 'Very narrow', 'Almost no stereo width. Fine for some styles; others open up with a little width in the highs.');
    }
    // sections
    if (loudest) {
      add('info', 'arr', `Loudest part ${clock(loudest.t)}–${clock(loudest.end)}`, `${loudest.v.toFixed(1)} LUFS on average.`, [r1(loudest.t)]);
      if (quietest && dur > 90) {
        const c = loudest.v - quietest.v;
        if (c < 2) add('check', 'arr', 'Little contrast between sections', `The quietest stretch in the middle (${clock(quietest.t)}) is only ${c.toFixed(1)} LU under the loudest. Breakdowns that drop more make the drops hit harder.`, [r1(quietest.t)]);
        else add('ok', 'arr', `Sections build: ${c.toFixed(1)} LU between breakdown and peak`, `Quietest middle stretch at ${clock(quietest.t)}.`, [r1(quietest.t)]);
      }
    }
    // technical
    if (lead > 2) add('check', 'tech', `${lead.toFixed(1)} s of silence at the start`, 'DJs and listeners hear nothing at first. Trim it unless it is meant to be there.');
    if (trail > 4) add('check', 'tech', `${trail.toFixed(1)} s of silence at the end`, 'Trim the tail unless it is meant to be there.');
    if (hardStart) add('check', 'tech', 'Starts abruptly', 'The first sample is already loud, which can click. A few milliseconds of fade-in fixes it.', [0]);
    if (hardEnd) add('check', 'tech', 'Ends abruptly', 'The sound is cut off at the last sample, which can click. Add a short fade-out.', [r1(dur - 0.1)]);
    if (dc > 0.004) add('check', 'tech', 'DC offset', `The wave sits off centre (${(20 * Math.log10(dc)).toFixed(0)} dBFS), wasting headroom. A high-pass filter around 20 Hz removes it.`);
    if (cutoff) add('check', 'tech', `Highs stop at ${(cutoff / 1000).toFixed(1)} kHz`, 'This file is lossless, but nothing is above that line: it was probably made from an MP3 or other compressed file. Export from the original project.');

    const rank = { issue: 0, check: 1, info: 2, ok: 3 };
    items.sort((a, b) => rank[a.sev] - rank[b.sev]);
    return {
      v: VERSION, at: Date.now(), family: fam, familyName: fl, duration: r1(dur),
      lufs: r1(lufs), lra: r1(lra), tp: r1(tpk), sp: r1(spk), plr: r1(plr), stMax: r1(loud.shortTermMax),
      corr: Math.round(corr * 100) / 100, corrLow: Math.round(corrLow * 100) / 100, monoLoss: r1(monoLoss), balance: r1(balance), mono: same,
      bands, target: CURVES[fam].v, tol: TOL, curve: { t0: cT0, dt: cDt, v: curve },
      marks: [...clips.map(e => ({ t: r1(e.t), k: 'clip' })), ...overs.map(e => ({ t: r1(e.t), k: 'over' })), ...isps.map(e => ({ t: r1(e.t), k: 'tp' }))].slice(0, 60),
      items,
    };
  }

  const api = { analyse, family, BANDS, BAND_NAME, BAND_WHAT, CURVES, TOL, VERSION };
  if (typeof self !== 'undefined' && typeof window === 'undefined' && typeof self.postMessage === 'function' && typeof module === 'undefined') {
    self.onmessage = e => {
      const d = e.data || {};
      try { self.postMessage({ id: d.id, ok: true, report: analyse(d) }); }
      catch (err) { self.postMessage({ id: d.id, ok: false, error: String(err && err.message || err) }); }
    };
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.PromoCatMixReport = api;
})(typeof self !== 'undefined' ? self : this);
