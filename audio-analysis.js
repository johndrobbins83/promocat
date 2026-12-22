/* PromoCat audio analysis engine v3
 * ─────────────────────────────────────────────────────────────────────
 *  analyzeAudio({ channels: Float32Array[], sampleRate }) →
 *    { bpm, bpmConfidence, beatOffset, downbeatOffset, variableTempo,
 *      key, camelot, keyConfidence,
 *      lufs, lra, truePeak, samplePeak, duration, analysisVersion }
 *
 *  BPM  — log-compressed spectral-flux onset curve over the WHOLE track,
 *         then every tempo is scored on beat + whole-bar repetition, how well
 *         hits sit on its 16th-note grid, and where the kicks and snares fall
 *         (so syncopated breaks aren't read at 2/3 speed), then a phase-coherent fit
 *         (DFT of the onset curve) at 0.005 BPM steps → reported to 0.1 BPM.
 *         The same fit yields the beat phase, so the UI can sync to beats.
 *  Key  — peak-picked, log-compressed chroma over the whole track,
 *         correlated against major/minor profiles in all 24 keys.
 *  LUFS — ITU-R BS.1770-4 / EBU R128: K-weighting, 400 ms gated blocks,
 *         integrated loudness, loudness range (EBU 3342), 4× true peak.
 *
 *  Runs as a Web Worker (postMessage) or as a plain script / Node module.
 */
(function (root) {
  'use strict';

  const VERSION = 3;

  // ── FFT (radix-2, in place) ─────────────────────────────────────────
  const _twiddles = {};
  function fft(re, im) {
    const N = re.length;
    for (let i = 1, j = 0; i < N; i++) {
      let bit = N >> 1;
      for (; j & bit; bit >>= 1) j ^= bit;
      j ^= bit;
      if (i < j) {
        let t = re[i]; re[i] = re[j]; re[j] = t;
        t = im[i]; im[i] = im[j]; im[j] = t;
      }
    }
    let tw = _twiddles[N];
    if (!tw) {
      tw = { c: new Float64Array(N >> 1), s: new Float64Array(N >> 1) };
      for (let k = 0; k < N >> 1; k++) { tw.c[k] = Math.cos(-2 * Math.PI * k / N); tw.s[k] = Math.sin(-2 * Math.PI * k / N); }
      _twiddles[N] = tw;
    }
    for (let len = 2; len <= N; len <<= 1) {
      const half = len >> 1, step = N / len;
      for (let i = 0; i < N; i += len) {
        for (let k = 0; k < half; k++) {
          const wr = tw.c[k * step], wi = tw.s[k * step];
          const a = i + k, b = a + half;
          const vr = re[b] * wr - im[b] * wi;
          const vi = re[b] * wi + im[b] * wr;
          re[b] = re[a] - vr; im[b] = im[a] - vi;
          re[a] += vr;        im[a] += vi;
        }
      }
    }
  }

  function hann(N) {
    const w = new Float32Array(N);
    for (let i = 0; i < N; i++) w[i] = 0.5 * (1 - Math.cos(2 * Math.PI * i / N));
    return w;
  }

  function toMono(channels) {
    if (channels.length === 1) return channels[0];
    const n = channels[0].length, out = new Float32Array(n), g = 1 / channels.length;
    for (const ch of channels) for (let i = 0; i < n; i++) out[i] += ch[i] * g;
    return out;
  }

  // Decimate by an integer factor with a windowed-sinc low-pass (no aliasing mush)
  function decimate(x, factor) {
    if (factor <= 1) return x;
    const taps = factor * 8 + 1, half = (taps - 1) >> 1, fc = 0.45 / factor;
    const h = new Float32Array(taps);
    let sum = 0;
    for (let i = 0; i < taps; i++) {
      const m = i - half;
      const sinc = m === 0 ? 2 * fc : Math.sin(2 * Math.PI * fc * m) / (Math.PI * m);
      h[i] = sinc * (0.42 - 0.5 * Math.cos(2 * Math.PI * i / (taps - 1)) + 0.08 * Math.cos(4 * Math.PI * i / (taps - 1)));
      sum += h[i];
    }
    for (let i = 0; i < taps; i++) h[i] /= sum;
    const n = Math.floor(x.length / factor), y = new Float32Array(n);
    for (let o = 0; o < n; o++) {
      const c = o * factor;
      let acc = 0;
      const lo = Math.max(0, c - half), hi = Math.min(x.length - 1, c + half);
      for (let k = lo; k <= hi; k++) acc += x[k] * h[k - c + half];
      y[o] = acc;
    }
    return y;
  }

  // ════════════════════════════════════════════════════════════════════
  // BPM + BEAT PHASE
  // ════════════════════════════════════════════════════════════════════
  const BPM_MIN = 60, BPM_MAX = 200;
  // Default octave-fold range. 87 vs 174 (DnB) or 70 vs 140 are equally valid
  // readings of the same pulse, so callers can pass a genre-derived range.
  const DEFAULT_RANGE = { lo: 85, hi: 175 };
  // Onset curve peaks ~25 ms before the audible attack (measured on synthetic
  // kicks at several tempos); corrected so beat-synced visuals land on the hit.
  const ONSET_LAG_SEC = 0.025;

  // Map a free-text genre to a sensible BPM range
  function rangeForGenre(genre) {
    const g = String(genre || '').toLowerCase();
    if (/drum|dnb|d&b|d n b|jungle|footwork|juke|neuro|liquid|jump.?up|halftime dnb/.test(g)) return { lo: 150, hi: 200 };
    if (/hip.?hop|rap|boom.?bap|lo.?fi|r&b|rnb|reggae(?!ton)|\bdub\b|downtempo|trip.?hop|soul|chill/.test(g)) return { lo: 60, hi: 118 };
    if (/hardcore|gabber|hardstyle|speedcore|frenchcore/.test(g)) return { lo: 140, hi: 200 };
    return DEFAULT_RANGE;
  }

  function onsetCurve(x, sr) {
    const N = 1024, H = 128, win = hann(N);
    const bins = N >> 1;
    const nFr = Math.max(0, Math.floor((x.length - N) / H) + 1);
    const re = new Float64Array(N), im = new Float64Array(N);
    const prev = new Float32Array(bins), cur = new Float32Array(bins);
    // Per-bin weights: emphasise kick/snare region, keep hats
    const w = new Float32Array(bins);
    for (let k = 1; k < bins; k++) {
      const f = k * sr / N;
      w[k] = f < 30 ? 0 : f < 200 ? 1.6 : f < 2500 ? 1.0 : f < 5500 ? 0.7 : 0.4;
    }
    const odf = new Float32Array(nFr), kick = new Float32Array(nFr), snare = new Float32Array(nFr);
    const bin = f => Math.round(f * N / sr);
    const kLo = bin(30), kHi = bin(140), mLo = bin(170), mHi = bin(1000), hLo = bin(1600), hHi = Math.min(bins - 1, bin(5200));
    for (let fr = 0; fr < nFr; fr++) {
      const off = fr * H;
      for (let i = 0; i < N; i++) { re[i] = x[off + i] * win[i]; im[i] = 0; }
      fft(re, im);
      let flux = 0, lowF = 0, midF = 0, highF = 0;
      for (let k = 1; k < bins; k++) {
        const m = Math.log1p(1000 * Math.sqrt(re[k] * re[k] + im[k] * im[k]));
        cur[k] = m;
        const d = m - prev[k];
        if (d > 0) {
          flux += d * w[k];
          if (k >= kLo && k <= kHi) lowF += d;
          else if (k >= mLo && k <= mHi) midF += d;
          else if (k >= hLo && k <= hHi) highF += d;
        }
      }
      if (fr > 0) {
        odf[fr] = flux;
        kick[fr] = lowF / (kHi - kLo + 1);
        // a snare hits the mids AND the highs at once — kicks lack the highs, hats lack the mids
        snare[fr] = Math.sqrt(midF / (mHi - mLo + 1) * highF / (hHi - hLo + 1));
      }
      prev.set(cur);
    }
    // Remove slow trends (local mean over ~0.4 s) and half-wave rectify
    const L = Math.max(1, Math.round(0.4 * sr / H / 2));
    const detrend = src => {
      const out = new Float32Array(nFr), pre = new Float64Array(nFr + 1);
      let acc = 0;
      for (let i = 0; i < nFr; i++) { acc += src[i]; pre[i + 1] = acc; }
      for (let i = 0; i < nFr; i++) {
        const lo = Math.max(0, i - L), hi = Math.min(nFr, i + L + 1);
        const v = src[i] - (pre[hi] - pre[lo]) / (hi - lo);
        out[i] = v > 0 ? v : 0;
      }
      return out;
    };
    return { odf: detrend(odf), kick: detrend(kick), snare: detrend(snare), hopSec: H / sr, frameCenterSec: (N / 2) / sr };
  }

  // Autocorrelation plus the magnitude spectrum of a curve (one FFT serves both).
  // spec(bpm) = how strongly the curve pulses at that rate, 0..1.
  function rhythm(x, hopSec) {
    let n = 1; while (n < 2 * x.length) n <<= 1;
    const re = new Float64Array(n), im = new Float64Array(n);
    let mean = 0; for (let i = 0; i < x.length; i++) mean += x[i]; mean /= x.length || 1;
    for (let i = 0; i < x.length; i++) re[i] = x[i] - mean;
    fft(re, im);
    const total = (mean * x.length) || 1, mag = new Float32Array(n >> 1);
    for (let i = 0; i < n >> 1; i++) mag[i] = Math.hypot(re[i], im[i]) / total;
    const spec = bpm => {
      const c = Math.round(bpm / 60 * hopSec * n);
      let m = 0;
      for (let i = Math.max(1, c - 2); i <= c + 2 && i < mag.length; i++) if (mag[i] > m) m = mag[i];
      return m;
    };
    for (let i = 0; i < n; i++) { re[i] = re[i] * re[i] + im[i] * im[i]; im[i] = 0; }
    // inverse via conj trick
    for (let i = 0; i < n; i++) im[i] = -im[i];
    fft(re, im);
    const out = new Float64Array(x.length);
    const z = re[0] || 1;
    for (let i = 0; i < x.length; i++) out[i] = re[i] / z;
    return { ac: out, spec };
  }

  function interp(arr, pos) {
    const i = Math.floor(pos), f = pos - i;
    if (i < 0 || i + 1 >= arr.length) return 0;
    return arr[i] * (1 - f) + arr[i + 1] * f;
  }

  // Phase-coherent tempo fit: magnitude of the onset curve's DFT at the beat
  // frequency (plus 2nd harmonic). Returns { mag, phase } for a given BPM.
  function beatFit(odf, hopSec, bpm, from, to) {
    const w = 2 * Math.PI * hopSec * bpm / 60;
    let r1 = 0, i1 = 0, r2 = 0, i2 = 0;
    // incremental rotation for speed
    const c1 = Math.cos(w), s1 = Math.sin(w);
    let cr = Math.cos(w * from), ci = -Math.sin(w * from);
    for (let f = from; f < to; f++) {
      const v = odf[f];
      if (v) {
        r1 += v * cr; i1 += v * ci;
        const c2r = cr * cr - ci * ci, c2i = 2 * cr * ci;
        r2 += v * c2r; i2 += v * c2i;
      }
      const nr = cr * c1 + ci * s1;
      ci = ci * c1 - cr * s1;
      cr = nr;
    }
    return { mag: Math.hypot(r1, i1) + 0.5 * Math.hypot(r2, i2), phase: Math.atan2(i1, r1) };
  }

  // Distinct hits per frame: local peaks that stand well clear of the average
  function hitRate(x) {
    let mean = 0, hits = 0;
    for (let i = 0; i < x.length; i++) mean += x[i];
    mean /= x.length || 1;
    for (let i = 2; i < x.length - 2; i++) {
      if (x[i] > 3 * mean && x[i] >= x[i - 1] && x[i] > x[i + 1] && x[i] >= x[i - 2] && x[i] >= x[i + 2]) hits++;
    }
    return hits / (x.length || 1);
  }

  function detectTempo(mono, sr, range) {
    const genreRange = !!range && range !== DEFAULT_RANGE;
    const PREF_LO = (range && range.lo) || DEFAULT_RANGE.lo;
    const PREF_HI = (range && range.hi) || DEFAULT_RANGE.hi;
    const target = 11025;
    const dec = Math.max(1, Math.floor(sr / target));
    const x = decimate(mono, dec), dsr = sr / dec;
    const { odf, kick, snare, hopSec, frameCenterSec } = onsetCurve(x, dsr);
    if (odf.length < 200) return null;

    // 1) Coarse: score every tempo on several kinds of evidence at once.
    //    Beat spacing alone isn't enough: jungle and broken beats put kicks and
    //    snares three 8th-notes apart, which looks like a steady beat at 2/3 of
    //    the real tempo (174 → 116, 162 → 108). But a wrong tempo doesn't repeat
    //    every bar, and its 16th-note grid misses most of the hits.
    const all = rhythm(odf, hopSec), kk = rhythm(kick, hopSec), sn = rhythm(snare, hopSec);
    const score = bpm => {
      const lag = 60 / bpm / hopSec;
      const rep = r => 0.5 * interp(r.ac, lag) + 0.5 * interp(r.ac, 2 * lag) + 0.9 * interp(r.ac, 4 * lag) + 0.5 * interp(r.ac, 8 * lag);
      const grid = 0.5 * all.spec(bpm * 4) + 0.5 * all.spec(bpm * 2) + 0.3 * all.spec(bpm);
      return rep(all) + 0.5 * rep(kk) + 0.5 * rep(sn) + 1.5 * grid;
    };
    const inRange = b => b >= PREF_LO && b <= PREF_HI;
    let coarse = 120, coarseS = -Infinity;
    for (let b = BPM_MIN; b <= BPM_MAX; b += 0.1) {
      const s = score(b) * (inRange(b) ? 1 : 0.75);
      if (s > coarseS) { coarseS = s; coarse = b; }
    }
    while (coarse < PREF_LO && coarse * 2 <= BPM_MAX) coarse *= 2;
    while (coarse > PREF_HI && coarse / 2 >= BPM_MIN) coarse /= 2;

    //    87 or 174? Both are valid readings of the same pulse, so go by how busy
    //    the drums are: drum & bass packs about twice as many hits into each slow
    //    beat as hip-hop or rock does at the same count. A genre, if set, decides.
    if (!genreRange && coarse >= 80 && coarse <= 190) {
      const slow = coarse >= 160 ? coarse / 2 : coarse;
      if (slow >= 85 && slow <= 95) coarse = hitRate(odf) / hopSec * 60 / slow >= 2.55 ? slow * 2 : slow;
    }

    // 2) Fine: phase-coherent fit over the whole track
    const n = odf.length;
    const fitRange = (lo, hi, step, from, to) => {
      let bb = lo, bm = -1, bp = 0;
      const mags = [];
      for (let b = lo; b <= hi + 1e-9; b += step) {
        const r = beatFit(odf, hopSec, b, from, to);
        mags.push(r.mag);
        if (r.mag > bm) { bm = r.mag; bb = b; bp = r.phase; }
      }
      return { bpm: bb, mag: bm, phase: bp, mags };
    };
    const wide = fitRange(coarse - 2, coarse + 2, 0.02, 0, n);
    const fine = fitRange(wide.bpm - 0.04, wide.bpm + 0.04, 0.002, 0, n);
    // parabolic refinement
    let bpm = fine.bpm;
    {
      const i = fine.mags.indexOf(Math.max(...fine.mags));
      if (i > 0 && i < fine.mags.length - 1) {
        const a = fine.mags[i - 1], b = fine.mags[i], c = fine.mags[i + 1];
        const d = (a - 2 * b + c);
        if (d < 0) bpm += 0.002 * 0.5 * (a - c) / d;
      }
    }
    const fitAt = beatFit(odf, hopSec, bpm, 0, n);

    // Confidence: peak vs. typical fit magnitude across the search window
    const sorted = wide.mags.slice().sort((a, b) => a - b);
    const median = sorted[sorted.length >> 1] || 1;
    const confidence = Math.max(0, Math.min(1, (fitAt.mag / median - 1) / 4));

    // Variable tempo check: per-segment fits (≈45 s windows)
    const segFrames = Math.round(45 / hopSec);
    const segBpms = [];
    if (n > segFrames * 1.5) {
      for (let s = 0; s + segFrames <= n; s += Math.round(segFrames / 2)) {
        const r = fitRange(bpm - 3, bpm + 3, 0.05, s, s + segFrames);
        segBpms.push(r.bpm);
      }
    }
    let variableTempo = false;
    if (segBpms.length >= 3) {
      const sb = segBpms.slice().sort((a, b) => a - b);
      const spread = sb[Math.floor(sb.length * 0.85)] - sb[Math.floor(sb.length * 0.15)];
      variableTempo = spread > 1.0;
      if (variableTempo) bpm = sb[sb.length >> 1];
    }

    // Beat phase → time of first beat. phase is angle of Σ odf·e^{-iωf};
    // onsets sit where ωf ≡ -phase (mod 2π)
    const period = 60 / bpm;
    const w = 2 * Math.PI * hopSec * bpm / 60;
    const ph = beatFit(odf, hopSec, bpm, 0, n).phase;
    let firstFrame = (-ph) / w;
    let beatOffset = firstFrame * hopSec + frameCenterSec + ONSET_LAG_SEC;
    beatOffset = ((beatOffset % period) + period) % period;

    // In heavily chopped breaks the average pulse can sit between two real beats.
    // If the track has a clear 16th-note grid, snap the beat onto it…
    const s16 = period / 4;
    const gridded = !variableTempo && all.spec(bpm * 4) >= 0.2;
    if (gridded) {
      const g = (-beatFit(odf, hopSec, bpm * 4, 0, n).phase) / (4 * w) * hopSec + frameCenterSec + ONSET_LAG_SEC;
      beatOffset += g - beatOffset - Math.round((g - beatOffset) / s16) * s16;
    }
    // …then find beat 1 from the drums: kick on 1, snares on 2 and 4 (or on 3
    // alone, in half-time). Slots are 16ths of a bar, counted from beatOffset.
    const K = new Float64Array(16), S = new Float64Array(16), O = new Float64Array(16);
    for (let k = 0; ; k++) {
      const f = Math.round((beatOffset + k * s16 - frameCenterSec - ONSET_LAG_SEC) / hopSec);
      if (f >= n) break;
      if (f < 0) continue;
      let mk = 0, ms = 0, mo = 0;
      for (let d = Math.max(0, f - 2); d <= f + 2 && d < n; d++) {
        if (kick[d] > mk) mk = kick[d];
        if (snare[d] > ms) ms = snare[d];
        if (odf[d] > mo) mo = odf[d];
      }
      K[k % 16] += mk; S[k % 16] += ms; O[k % 16] += mo;
    }
    for (const a of [K, S, O]) { const t = a.reduce((x, y) => x + y, 0) || 1; for (let i = 0; i < 16; i++) a[i] /= t; }
    let slot = 0, slotS = -Infinity;
    for (let k = 0; k < 16; k += gridded ? 1 : 4) {
      const at = (a, i) => a[(k + i) % 16];
      const backbeat = at(S, 4) + at(S, 12) - at(S, 0) - at(S, 8);
      const halfTime = 1.5 * at(S, 8) - at(S, 0) - 0.5 * (at(S, 4) + at(S, 12));
      const pulse = at(O, 0) + at(O, 4) + at(O, 8) + at(O, 12);            // moving off the main pulse has to earn it
      const v = 1.2 * at(K, 0) + 0.5 * at(K, 8) + Math.max(backbeat, halfTime) + 0.6 * pulse + 0.2 * at(O, 0);
      if (v > slotS) { slotS = v; slot = k; }
    }
    const bar1 = beatOffset + slot * s16;
    beatOffset = ((bar1 % period) + period) % period;
    const db = ((Math.round((bar1 - beatOffset) / period) % 4) + 4) % 4;
    const downbeatOffset = beatOffset + db * period;

    return {
      bpm: Math.round(bpm * 10) / 10,
      bpmExact: bpm,
      bpmConfidence: Math.round(confidence * 100) / 100,
      beatOffset: Math.round(beatOffset * 1000) / 1000,
      downbeatOffset: Math.round(downbeatOffset * 1000) / 1000,
      variableTempo,
    };
  }

  // ════════════════════════════════════════════════════════════════════
  // KEY
  // ════════════════════════════════════════════════════════════════════
  const NOTES = ['C', 'C#', 'D', 'Eb', 'E', 'F', 'F#', 'G', 'Ab', 'A', 'Bb', 'B'];
  // Camelot wheel numbers indexed by tonic pitch class
  const CAMELOT_MAJ = [8, 3, 10, 5, 12, 7, 2, 9, 4, 11, 6, 1];
  const CAMELOT_MIN = [5, 12, 7, 2, 9, 4, 11, 6, 1, 8, 3, 10];
  // Temperley (2007) / Krumhansl-blend profiles — robust on dense mixes
  const PROF_MAJ = [5.0, 2.0, 3.5, 2.0, 4.5, 4.0, 2.0, 4.5, 2.0, 3.5, 1.5, 4.0];
  const PROF_MIN = [5.0, 2.0, 3.5, 4.5, 2.0, 4.0, 2.0, 4.5, 3.5, 2.0, 1.5, 4.0];

  function pearson(a, b) {
    let ma = 0, mb = 0;
    for (let i = 0; i < 12; i++) { ma += a[i]; mb += b[i]; }
    ma /= 12; mb /= 12;
    let cov = 0, va = 0, vb = 0;
    for (let i = 0; i < 12; i++) { const x = a[i] - ma, y = b[i] - mb; cov += x * y; va += x * x; vb += y * y; }
    return va > 0 && vb > 0 ? cov / Math.sqrt(va * vb) : 0;
  }

  function chromagram(mono, sr) {
    const dec = Math.max(1, Math.floor(sr / 11025));
    const x = decimate(mono, dec), dsr = sr / dec;
    const N = 8192, H = 2048, win = hann(N), bins = N >> 1;
    const re = new Float64Array(N), im = new Float64Array(N), mag = new Float32Array(bins);
    // bin → (pitch class, weight) with triangular weighting around semitone centres
    const pc = new Int8Array(bins).fill(-1), pw = new Float32Array(bins);
    for (let k = 1; k < bins; k++) {
      const f = k * dsr / N;
      if (f < 55 || f > 2100) continue; // A1 … C7
      const midi = 69 + 12 * Math.log2(f / 440);
      const nearest = Math.round(midi), dist = Math.abs(midi - nearest);
      if (dist > 0.4) continue;
      pc[k] = ((nearest % 12) + 12) % 12;
      pw[k] = 1 - dist / 0.4;
    }
    const total = new Float64Array(12);
    const frames = [];
    for (let off = 0; off + N <= x.length; off += H) {
      let energy = 0;
      for (let i = 0; i < N; i++) { const v = x[off + i]; re[i] = v * win[i]; im[i] = 0; energy += v * v; }
      if (energy / N < 1e-7) continue; // skip silence
      fft(re, im);
      let mean = 0;
      for (let k = 1; k < bins; k++) { mag[k] = Math.log1p(100 * Math.hypot(re[k], im[k])); mean += mag[k]; }
      mean /= bins;
      const c = new Float64Array(12);
      // spectral peaks only (tonal partials), above the frame's noise floor
      for (let k = 2; k < bins - 2; k++) {
        if (pc[k] < 0) continue;
        const m = mag[k];
        if (m > mag[k - 1] && m >= mag[k + 1] && m > mean * 1.5) c[pc[k]] += (m - mean) * pw[k];
      }
      let s = 0; for (let i = 0; i < 12; i++) s += c[i];
      if (s > 0) { for (let i = 0; i < 12; i++) { c[i] /= s; total[i] += c[i]; } frames.push(c); }
    }
    return { total, frames };
  }

  function detectKey(mono, sr) {
    const { total, frames } = chromagram(mono, sr);
    if (!frames.length) return null;
    const scores = [];
    for (let root = 0; root < 12; root++) {
      // Profile rotated so index `root` holds the tonic weight:
      // prof[i] = PROFILE[(i - root) mod 12]   (the old reader rotated the
      // other way, mirroring every key except C and F#)
      const pMaj = [], pMin = [];
      for (let i = 0; i < 12; i++) { pMaj.push(PROF_MAJ[(i - root + 12) % 12]); pMin.push(PROF_MIN[(i - root + 12) % 12]); }
      scores.push({ root, mode: 'maj', r: pearson(total, pMaj) });
      scores.push({ root, mode: 'min', r: pearson(total, pMin) });
    }
    scores.sort((a, b) => b.r - a.r);
    const top = scores[0], second = scores[1];
    const conf = Math.max(0, Math.min(1, (top.r - second.r) * 8 + (top.r - 0.5)));
    const name = NOTES[top.root] + ' ' + top.mode;
    const camelot = (top.mode === 'maj' ? CAMELOT_MAJ[top.root] + 'B' : CAMELOT_MIN[top.root] + 'A');
    return { key: name, camelot, keyConfidence: Math.round(conf * 100) / 100 };
  }

  // ════════════════════════════════════════════════════════════════════
  // LOUDNESS (ITU-R BS.1770-4, EBU R128 / Tech 3341 / 3342)
  // ════════════════════════════════════════════════════════════════════
  function kWeightingCoeffs(fs) {
    // Stage 1: high-shelf (head) — libebur128 formulation, exact at any fs
    let f0 = 1681.974450955533, G = 3.999843853973347, Q = 0.7071752369554196;
    let K = Math.tan(Math.PI * f0 / fs);
    const Vh = Math.pow(10, G / 20), Vb = Math.pow(Vh, 0.4996667741545416);
    let a0 = 1 + K / Q + K * K;
    const s1 = {
      b0: (Vh + Vb * K / Q + K * K) / a0, b1: 2 * (K * K - Vh) / a0, b2: (Vh - Vb * K / Q + K * K) / a0,
      a1: 2 * (K * K - 1) / a0, a2: (1 - K / Q + K * K) / a0,
    };
    // Stage 2: high-pass (RLB)
    f0 = 38.13547087602444; Q = 0.5003270373238773;
    K = Math.tan(Math.PI * f0 / fs);
    a0 = 1 + K / Q + K * K;
    const s2 = { b0: 1, b1: -2, b2: 1, a1: 2 * (K * K - 1) / a0, a2: (1 - K / Q + K * K) / a0 };
    return [s1, s2];
  }

  function biquad(x, c) {
    const y = new Float32Array(x.length);
    let x1 = 0, x2 = 0, y1 = 0, y2 = 0;
    for (let i = 0; i < x.length; i++) {
      const v = c.b0 * x[i] + c.b1 * x1 + c.b2 * x2 - c.a1 * y1 - c.a2 * y2;
      x2 = x1; x1 = x[i]; y2 = y1; y1 = v; y[i] = v;
    }
    return y;
  }

  function loudness(channels, sr) {
    const [s1, s2] = kWeightingCoeffs(sr);
    // Per-channel weights: L, R, C = 1.0; surrounds (ch 3,4 of 5.1 order L R C LFE Ls Rs) = 1.41; LFE ignored
    const weights = channels.map((_, i) => channels.length >= 6 ? [1, 1, 1, 0, 1.41, 1.41][i] ?? 1 : 1);
    const filtered = channels.map(ch => biquad(biquad(ch, s1), s2));
    const n = channels[0].length;
    // cumulative sums of squares per channel for fast arbitrary windows
    const step = Math.round(sr * 0.1);           // 100 ms
    const nSteps = Math.floor(n / step);
    const stepPow = new Float64Array(nSteps);    // weighted Σ mean-square per 100 ms
    for (let c = 0; c < filtered.length; c++) {
      if (!weights[c]) continue;
      const f = filtered[c];
      for (let s = 0; s < nSteps; s++) {
        let acc = 0;
        for (let i = s * step, e = i + step; i < e; i++) acc += f[i] * f[i];
        stepPow[s] += weights[c] * acc / step;
      }
    }
    const blockLoud = (len) => { // len in 100 ms steps
      const out = [];
      for (let s = 0; s + len <= nSteps; s++) {
        let p = 0; for (let k = 0; k < len; k++) p += stepPow[s + k];
        p /= len;
        out.push(p);
      }
      return out;
    };
    const toLufs = p => -0.691 + 10 * Math.log10(p);

    // Integrated: 400 ms blocks, 75 % overlap, abs gate −70, relative gate −10 LU
    const blocks = blockLoud(4);
    let lufs = null;
    {
      const g1 = blocks.filter(p => p > 0 && toLufs(p) > -70);
      if (g1.length) {
        const rel = toLufs(g1.reduce((a, b) => a + b, 0) / g1.length) - 10;
        const g2 = g1.filter(p => toLufs(p) > rel);
        if (g2.length) lufs = toLufs(g2.reduce((a, b) => a + b, 0) / g2.length);
      }
    }
    // Loudness range: 3 s short-term blocks, abs gate −70, relative gate −20, P95 − P10
    let lra = null;
    {
      const st = blockLoud(30).filter(p => p > 0 && toLufs(p) > -70);
      if (st.length > 2) {
        const rel = toLufs(st.reduce((a, b) => a + b, 0) / st.length) - 20;
        const vals = st.map(toLufs).filter(v => v > rel).sort((a, b) => a - b);
        if (vals.length > 2) {
          const pct = q => vals[Math.min(vals.length - 1, Math.max(0, Math.round(q * (vals.length - 1))))];
          lra = pct(0.95) - pct(0.10);
        }
      }
    }
    // Short-term max (3 s) — handy "loudest section" number
    let stMax = null;
    { const st = blockLoud(30); if (st.length) stMax = toLufs(Math.max(...st)); }

    return { lufs, lra, shortTermMax: stMax };
  }

  // 4× oversampled true peak (BS.1770-4 Annex 2 style polyphase FIR)
  let _tpFilter = null;
  function truePeakFilter() {
    if (_tpFilter) return _tpFilter;
    const L = 4, taps = 48, h = new Float64Array(taps), mid = (taps - 1) / 2;
    for (let i = 0; i < taps; i++) {
      const m = i - mid;
      const sinc = Math.abs(m) < 1e-9 ? 1 : Math.sin(Math.PI * m / L) / (Math.PI * m / L);
      const win = 0.5 * (1 - Math.cos(2 * Math.PI * (i + 0.5) / taps)); // Hann
      h[i] = sinc * win;
    }
    // split into 4 phases of 12 taps; normalise each phase to unity DC gain
    const phases = [];
    for (let p = 0; p < L; p++) {
      const ph = []; let s = 0;
      for (let i = p; i < taps; i += L) { ph.push(h[i]); s += h[i]; }
      phases.push(ph.map(v => v / s));
    }
    return (_tpFilter = phases);
  }
  function truePeak(channels) {
    let sPeak = 0;
    for (const ch of channels) for (let i = 0; i < ch.length; i++) { const a = Math.abs(ch[i]); if (a > sPeak) sPeak = a; }
    if (sPeak === 0) return { truePeak: -Infinity, samplePeak: -Infinity };
    const phases = truePeakFilter(), T = phases[0].length, thr = sPeak * 0.5;
    let tPeak = sPeak;
    for (const ch of channels) {
      for (let n = T; n < ch.length; n++) {
        // inter-sample overs only happen next to big samples: skip the rest
        if (Math.abs(ch[n - (T >> 1)]) < thr && Math.abs(ch[n - (T >> 1) + 1]) < thr) continue;
        for (let p = 0; p < phases.length; p++) {
          const ph = phases[p];
          let acc = 0;
          for (let k = 0; k < T; k++) acc += ph[k] * ch[n - k];
          const a = Math.abs(acc);
          if (a > tPeak) tPeak = a;
        }
      }
    }
    const db = v => 20 * Math.log10(v);
    return { truePeak: db(tPeak), samplePeak: db(sPeak) };
  }

  // ════════════════════════════════════════════════════════════════════
  function round1(v) { return v == null || !isFinite(v) ? null : Math.round(v * 10) / 10; }

  function analyzeAudio({ channels, sampleRate, skip = {}, genre = '', bpmRange = null }) {
    const t0 = Date.now();
    const mono = toMono(channels);
    const out = { analysisVersion: VERSION, duration: Math.round(mono.length / sampleRate * 10) / 10 };
    if (!skip.tempo) Object.assign(out, detectTempo(mono, sampleRate, bpmRange || rangeForGenre(genre)) || {});
    if (!skip.key) Object.assign(out, detectKey(mono, sampleRate) || {});
    if (!skip.loudness) {
      const l = loudness(channels, sampleRate);
      const tp = truePeak(channels);
      out.lufs = round1(l.lufs);
      out.lra = round1(l.lra);
      out.shortTermMax = round1(l.shortTermMax);
      out.truePeak = round1(tp.truePeak);
      out.samplePeak = round1(tp.samplePeak);
    }
    out.ms = Date.now() - t0;
    return out;
  }

  const api = { analyzeAudio, detectTempo, detectKey, loudness, truePeak, kWeightingCoeffs, rangeForGenre, NOTES, VERSION };

  // Web Worker entry
  if (typeof self !== 'undefined' && typeof window === 'undefined' && typeof self.postMessage === 'function' && typeof module === 'undefined') {
    self.onmessage = (e) => {
      const { id, channels, sampleRate, skip, genre, bpmRange } = e.data || {};
      try { self.postMessage({ id, ok: true, result: analyzeAudio({ channels, sampleRate, skip, genre, bpmRange }) }); }
      catch (err) { self.postMessage({ id, ok: false, error: String(err && err.message || err) }); }
    };
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.PromoCatAnalysis = api;
})(typeof self !== 'undefined' ? self : this);
