// The gate, in 3D. Everything is built by code. Packets travel along +x through five gates.
import * as T from 'three';
import { Reflector } from 'three/addons/objects/Reflector.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';

const BRASS = 0xe0a63c, BAD = 0xff4a26, GOOD = 0xd9f2e6, FLOOR = -2.35;
const mix = (a, b, t) => a + (b - a) * t, clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), ease = t => t * t * (3 - 2 * t);
const wait = ms => new Promise(r => setTimeout(r, ms));

export function createScene(canvas, { calm = false } = {}) {
  const renderer = new T.WebGLRenderer({ canvas, antialias: false, powerPreference: 'high-performance' });
  renderer.toneMapping = T.ACESFilmicToneMapping; renderer.toneMappingExposure = 1.15;
  const scene = new T.Scene(); scene.background = new T.Color(0x070908); scene.fog = new T.Fog(0x070908, 18, 46);
  const cam = new T.PerspectiveCamera(32, 1, .1, 90);

  // Studio: long light strips give machined metal its highlights.
  { const s = new T.Scene(), strip = (w, h, x, y, z, c, k) => { const m = new T.Mesh(new T.PlaneGeometry(w, h), new T.MeshBasicMaterial({ color: new T.Color(c).multiplyScalar(k), side: 2 })); m.position.set(x, y, z); m.lookAt(0, 0, 0); s.add(m); };
    s.background = new T.Color(0x050606);
    strip(14, 1.2, 0, 9, 3, 0xfff3dc, 9); strip(3, 9, -9, 2, 5, 0xe8f3ff, 7); strip(5, 5, -10, 3, -1, 0xffe9c8, 3.2); strip(9, 2.4, -4, 5, 10, 0xf2f6ff, 3); strip(1.4, 8, 9, 1, -5, 0xffc46b, 5); strip(10, .5, 0, 1, -10, 0xdfeee8, 4); strip(6, 3, 4, 5, 9, 0xffffff, .8);
    const g = new T.PMREMGenerator(renderer); scene.environment = g.fromScene(s, .02).texture; g.dispose(); }
  const key = new T.DirectionalLight(0xffe6bf, 1.6); key.position.set(-4, 8, 6); scene.add(key); const face = new T.DirectionalLight(0xdfeaff, 2.4); face.position.set(-10, 3, 4); scene.add(face);

  const steel = new T.MeshStandardMaterial({ color: 0x767d7b, metalness: 1, roughness: .34 }), dark = new T.MeshStandardMaterial({ color: 0x59625f, metalness: .92, roughness: .42 }),
    brass = new T.MeshStandardMaterial({ color: BRASS, metalness: 1, roughness: .28 });
  const box = (w, h, d, m) => new T.Mesh(new T.BoxGeometry(w, h, d), m);
  const rounded = (w, h, r, s = new T.Shape()) => { const x = -w / 2, y = -h / 2; s.moveTo(x + r, y); s.lineTo(x + w - r, y); s.quadraticCurveTo(x + w, y, x + w, y + r); s.lineTo(x + w, y + h - r); s.quadraticCurveTo(x + w, y + h, x + w - r, y + h); s.lineTo(x + r, y + h); s.quadraticCurveTo(x, y + h, x, y + h - r); s.lineTo(x, y + r); s.quadraticCurveTo(x, y, x + r, y); return s; };

  const frameShape = rounded(4.1, 4.3, .42); frameShape.holes.push(rounded(3, 3.2, .26, new T.Path()));
  const frameGeo = new T.ExtrudeGeometry(frameShape, { depth: .42, bevelEnabled: true, bevelSize: .06, bevelThickness: .06, bevelSegments: 4, curveSegments: 10 }); frameGeo.translate(0, 0, -.21);
  const lineShape = rounded(3.02, 3.22, .27); lineShape.holes.push(rounded(2.93, 3.13, .24, new T.Path()));
  const lineGeo = new T.ExtrudeGeometry(lineShape, { depth: .64, bevelEnabled: false }); lineGeo.translate(0, 0, -.32);
  const boltGeo = new T.CylinderGeometry(.075, .075, .08, 6).rotateX(Math.PI / 2);

  const mechanisms = [
    // 1 clean the text: nested focusing rings
    g => { const rings = [1.32, 1.02, .74].map((r, i) => { const o = new T.Group(); o.add(new T.Mesh(new T.TorusGeometry(r, .045, 10, 80), i === 1 ? brass : steel)); for (let k = 0; k < 3 + i; k++) { const a = k / (3 + i) * 6.283, b = box(.22, .1, .14, steel); b.position.set(Math.cos(a) * r, Math.sin(a) * r, 0); b.rotation.z = a; o.add(b); } g.add(o); return o; });
      return (open, t) => rings.forEach((o, i) => { o.rotation.z = t * (.25 + i * .14) * (i % 2 ? -1 : 1); o.scale.setScalar(mix(.8, 1.04, open)); }); },
    // 2 known signatures: the portcullis itself
    g => { const p = new T.Group(); for (let i = 0; i < 6; i++) { const x = -1.2 + i * .48, b = new T.Mesh(new T.CylinderGeometry(.052, .052, 3, 10), steel), c = new T.Mesh(new T.ConeGeometry(.085, .26, 8), brass); b.position.x = x; c.position.set(x, -1.6, 0); c.rotation.x = Math.PI; p.add(b, c); }
      for (let i = 0; i < 4; i++) { const b = box(2.7, .09, .07, dark); b.position.y = -1 + i * .74; p.add(b); } g.add(p); return open => { p.position.y = open * 1.55; p.scale.y = mix(1, .5, open); }; },
    // 3 trained model: a lattice of nodes
    g => { const o = new T.Group(), geo = new T.IcosahedronGeometry(1.22, 1), pos = geo.attributes.position, seen = new Set(), pts = [];
      for (let i = 0; i < pos.count; i++) { const v = new T.Vector3().fromBufferAttribute(pos, i), k = v.toArray().map(n => n.toFixed(2)).join(); if (!seen.has(k)) { seen.add(k); pts.push(v); } }
      o.add(new T.LineSegments(new T.EdgesGeometry(geo), new T.LineBasicMaterial({ color: 0x9fb8ad, transparent: true, opacity: .55 })));
      const n = new T.InstancedMesh(new T.SphereGeometry(.06, 12, 10), brass, pts.length), m = new T.Matrix4(); pts.forEach((v, i) => n.setMatrixAt(i, m.makeTranslation(v))); o.add(n); o.scale.z = .45; g.add(o);
      return (open, t) => { o.rotation.z = t * .12; o.children.forEach(c => c.rotation.y = t * .3); o.scale.x = o.scale.y = mix(.72, 1.1, open); }; },
    // 4 data guard: iris shutter
    g => { const s = new T.Shape(); s.moveTo(0, 0); s.quadraticCurveTo(.95, .1, 1.5, 1.05); s.quadraticCurveTo(.7, 1.02, 0, 0); const geo = new T.ExtrudeGeometry(s, { depth: .03, bevelEnabled: true, bevelSize: .012, bevelThickness: .012, bevelSegments: 1 }), bl = [];
      for (let i = 0; i < 9; i++) { const h = new T.Group(), b = new T.Mesh(geo, i % 3 ? steel : dark); h.rotation.z = i / 9 * 6.283; b.position.set(-1.42, 0, i * .012 - .05); h.add(b); g.add(h); bl.push(b); }
      const r = new T.Mesh(new T.TorusGeometry(1.44, .05, 10, 80), brass); g.add(r); return open => bl.forEach(b => b.rotation.z = mix(-.42, .62, open)); },
    // 5 policy: vault doors
    g => { const side = [-1, 1].map(k => { const d = new T.Group(), slab = box(1.46, 3.1, .16, dark); slab.position.x = k * .74; d.add(slab); for (let i = 0; i < 3; i++) { const b = box(.9, .1, .24, steel); b.position.set(k * .78, -1 + i, 0); d.add(b); } g.add(d); return d; });
      const w = new T.Group(); w.add(new T.Mesh(new T.TorusGeometry(.4, .05, 10, 48), brass)); for (let i = 0; i < 3; i++) { const b = box(.8, .055, .06, brass); b.rotation.z = i * Math.PI / 3; w.add(b); } w.position.z = -.2; side[0].add(w); w.position.x = -.7;
      return open => { side.forEach((d, i) => { d.position.x = (i ? 1 : -1) * open * 1.02; d.scale.x = mix(1, .42, open); }); w.rotation.z = open * 4; }; },
  ];
  const gates = mechanisms.map(make => { const g = new T.Group(), light = new T.MeshBasicMaterial({ color: BRASS }), mech = new T.Group(); g.add(new T.Mesh(frameGeo, dark), new T.Mesh(lineGeo, light), mech);
    for (const x of [-1.78, 1.78]) for (const y of [-1.85, 0, 1.85]) for (const z of [-.29, .29]) { const b = new T.Mesh(boltGeo, steel); b.position.set(x, y, z); g.add(b); }
    const foot = box(4.4, .14, .8, steel); foot.position.y = -2.24; g.add(foot); g.rotation.y = -Math.PI / 2; scene.add(g);
    return { g, light, tick: make(mech), open: .5, want: .5, glow: .5, tint: new T.Color(BRASS), hold: 0 }; });

  // Floor: a real mirror, darkened and faded with distance.
  const shader = { name: 'Floor', uniforms: { color: { value: null }, tDiffuse: { value: null }, textureMatrix: { value: null } },
    vertexShader: 'uniform mat4 textureMatrix; varying vec4 vUv; varying vec3 w; void main(){ vUv=textureMatrix*vec4(position,1.); w=(modelMatrix*vec4(position,1.)).xyz; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); }',
    fragmentShader: 'uniform sampler2D tDiffuse; varying vec4 vUv; varying vec3 w; void main(){ vec2 u=vUv.xy/vUv.w; vec3 c=vec3(0.); for(int i=-2;i<=2;i++) for(int j=-1;j<=1;j++) c+=texture2D(tDiffuse,u+vec2(float(i),float(j))*.0022).rgb; c/=15.; float f=smoothstep(22.,3.,length(w.xz)); vec2 g=abs(fract(w.xz/1.6)-.5); float l=smoothstep(.492,.5,max(g.x,g.y)); gl_FragColor=vec4(mix(vec3(.0022,.0028,.0025),c*.3+vec3(.004)*(1.+l*2.),f),1.); }' };
  const floor = new Reflector(new T.PlaneGeometry(90, 60), { textureWidth: 768, textureHeight: 512, shader, clipBias: .003 }); floor.rotation.x = -Math.PI / 2; floor.position.y = FLOOR; scene.add(floor);
  // The mirror camera sees left and right swapped, so an off-centre view must be swapped for it too.
  const draw = floor.onBeforeRender; floor.onBeforeRender = (r, s, c) => { const e = c.projectionMatrix.elements; e[8] *= -1; draw(r, s, c); e[8] *= -1; };

  // Background traffic
  const N = 34, traffic = new T.InstancedMesh(new T.CapsuleGeometry(.035, .34, 4, 8).rotateZ(Math.PI / 2), new T.MeshBasicMaterial({ color: 0xffffff }), N), M = new T.Matrix4(), Q = new T.Quaternion(), V = new T.Vector3(), S = new T.Vector3(), C = new T.Color(); traffic.frustumCulled = false; scene.add(traffic);
  const fresh = (p, spread) => Object.assign(p, { u: spread ? Math.random() * 7.5 - .7 : -.7 - Math.random() * .3, y: (Math.random() - .5) * 1.5, z: (Math.random() - .5) * 1.4, v: .5 + Math.random() * .5, stop: Math.random() < .2 ? Math.floor(Math.random() * 5) : -1, dead: false });
  const flow = Array.from({ length: N }, () => fresh({}, true));

  // Sparks
  const K = 420, sp = new Float32Array(K * 3).fill(-99), sv = new Float32Array(K * 3), life = new Float32Array(K), sg = new T.BufferGeometry(); sg.setAttribute('position', new T.BufferAttribute(sp, 3)); const sc = new Float32Array(K * 3); sg.setAttribute('color', new T.BufferAttribute(sc, 3));
  const sparks = new T.Points(sg, new T.PointsMaterial({ size: .06, vertexColors: true, blending: T.AdditiveBlending, transparent: true, depthWrite: false })); sparks.frustumCulled = false; scene.add(sparks); let si = 0;
  const burst = (x, y, z, n, pow = 1) => { for (let k = 0; k < n; k++) { const i = si++ % K; sp.set([x - .1, y, z], i * 3); sv.set([-Math.random() * 3 * pow, (Math.random() - .35) * 4 * pow, (Math.random() - .5) * 4 * pow], i * 3); life[i] = .5 + Math.random() * .7; } };

  // The message you sent
  const hero = new T.Group(), core = new T.Mesh(new T.IcosahedronGeometry(.2, 2), new T.MeshBasicMaterial()), trail = new T.Mesh(new T.ConeGeometry(.13, 1.9, 20, 1, true).rotateZ(Math.PI / 2 ), new T.MeshBasicMaterial({ transparent: true, opacity: .35, blending: T.AdditiveBlending, depthWrite: false })), lamp = new T.PointLight(GOOD, 14, 7); trail.position.x = -1; trail.scale.x = -1; hero.add(core, trail, lamp); hero.visible = false; scene.add(hero);
  const paint = c => { core.material.color.set(c).multiplyScalar(1.7); trail.material.color.set(c); lamp.color.set(c); };

  const composer = new EffectComposer(renderer, new T.WebGLRenderTarget(4, 4, { type: T.HalfFloatType, samples: 4 })), bloom = new UnrealBloomPass(new T.Vector2(4, 4), .42, .5, .82); composer.addPass(new RenderPass(scene, cam)); composer.addPass(bloom); composer.addPass(new OutputPass());

  // Camera path for the film, one entry per caption. Then the console view.
  const film = [
    { gap: .92, p: [-9.5, 2.6, 11.5], t: [0, -.15, 0] },
    { gap: 3.5, p: [-14, 5.4, 26], t: [-.2, -.2, 0] },
    { gap: 3.1, p: [-12.4, 2.4, 12.5], t: [-3.7, -.1, 0] },
    { gap: 2.5, p: [-18.5, 2.4, 9.5], t: [.6, -.1, 0] },
    { gap: 1.25, p: [-6, 3.4, 15.5], t: [0, -.1, 0] }];
  const desk = { gap: 3.5, p: [-10.5, 3.6, 24.5], t: [0, -.4, 0] };
  const now = { gap: .92, p: new T.Vector3(...film[0].p), t: new T.Vector3(), ox: 0, oy: 0 }; let mode = 'film', prog = 0, sprog = 0, W = 1, H = 1, running = true, visible = true, busy = false, dpr = Math.min(devicePixelRatio, 1.75), slow = 0;
  const resize = () => { W = innerWidth; H = innerHeight; renderer.setPixelRatio(dpr); renderer.setSize(W, H, false); composer.setPixelRatio(dpr); composer.setSize(W, H); }; addEventListener('resize', resize); resize();

  const gx = i => (i - 2) * now.gap;
  const pointer = { x: 0, y: 0 }; addEventListener('pointermove', e => { pointer.x = e.clientX / W - .5; pointer.y = e.clientY / H - .5; });
  let last = performance.now(), time = 0, onframe = () => { }; const A = new T.Vector3(), B = new T.Vector3();
  function frame(ts) {
    requestAnimationFrame(frame); const raw = (ts - last) / 1000; last = ts; if (!running || !visible) return; const dt = clamp(raw, 0, .05); time += calm ? 0 : dt;
    // Weak graphics: lower the resolution until motion is smooth.
    if (raw > .034 && raw < .5) { if (++slow > 40 && dpr > .6) { dpr = Math.max(.6, dpr * .8); slow = 0; resize(); } } else slow = Math.max(0, slow - 1);
    const k = calm ? 1 : 1 - Math.exp(-dt * 4.5); sprog += (prog - sprog) * k; const narrow = W / H < 1.05; let gap, ox, oy;
    if (mode === 'film') { const i = Math.min(3, Math.floor(sprog)), f = ease(clamp(sprog - i)), a = film[i], b = film[i + 1]; gap = mix(a.gap, b.gap, f); A.fromArray(a.p).lerp(B.fromArray(b.p), f); now.p.lerp(A, k); A.fromArray(a.t).lerp(B.fromArray(b.t), f); now.t.lerp(A, k); ox = narrow ? 0 : -.235; oy = narrow ? .2 : 0; }
    else { gap = desk.gap; now.p.lerp(A.fromArray(desk.p), k); now.t.lerp(A.fromArray(desk.t), k); ox = 0; oy = narrow ? .3 : .268; }
    now.gap += (gap - now.gap) * k; now.ox += (ox - now.ox) * k; now.oy += (oy - now.oy) * k;
    cam.position.copy(now.p).sub(now.t).multiplyScalar(narrow ? (mode === 'film' ? 1.75 : 2.35) : Math.max(1, 1.5 / (W / H))).add(now.t); if (!calm) { cam.position.x += pointer.x * .8; cam.position.y -= pointer.y * .5; } cam.position.y = Math.max(FLOOR + .5, cam.position.y); cam.lookAt(now.t); const far = cam.position.distanceTo(now.t); scene.fog.near = far; scene.fog.far = far + 30; cam.aspect = W / H; cam.setViewOffset(W, H, now.ox * W, now.oy * H, W, H);

    for (const g of gates) g.want = busy ? g.want : .55 + Math.sin(time * .5 + gates.indexOf(g)) * .25;
    // traffic
    flow.forEach((p, i) => { if (!busy && !calm) p.u += p.v * dt * (mode === 'film' ? .75 : .5); const lim = p.stop + 1; if (p.stop >= 0 && p.u >= p.stop - .06) { burst(gx(p.stop), p.y, p.z, 9, .55); const g = gates[p.stop]; g.hold = Math.max(g.hold, .35); g.tint.set(BAD); fresh(p); } else if (p.u > 7) fresh(p);
      const far = clamp((p.u + .75) * 2.6) * clamp((6.6 - p.u) * 1.2); S.set(1, 1, 1).multiplyScalar(busy ? 0.001 : Math.max(.001, far)); traffic.setMatrixAt(i, M.compose(V.set(gx(p.u), p.y, p.z), Q, S)); traffic.setColorAt(i, C.set(p.stop >= 0 ? BAD : GOOD).multiplyScalar(p.stop >= 0 ? 1.7 : .9)); }); traffic.instanceMatrix.needsUpdate = true; traffic.instanceColor.needsUpdate = true;
    gates.forEach((g, i) => { g.g.position.x = gx(i); g.open += (g.want - g.open) * (1 - Math.exp(-dt * 9)); g.tick(ease(clamp(g.open)), time + i); g.hold = Math.max(0, g.hold - dt); if (!busy && !g.hold) g.tint.set(BRASS); C.copy(g.tint).multiplyScalar(g.glow * (g.hold ? 1.8 : 1)); g.light.color.lerp(C, 1 - Math.exp(-dt * 8)); });
    for (let i = 0; i < K; i++) { if (life[i] <= 0) continue; life[i] -= dt; const j = i * 3; sv[j + 1] -= 6 * dt; for (let q = 0; q < 3; q++) sp[j + q] += sv[j + q] * dt; if (sp[j + 1] < FLOOR + .03) { sp[j + 1] = FLOOR + .03; sv[j + 1] *= -.35; } const l = clamp(life[i] * 1.6); sc.set([2.2 * l, .75 * l, .3 * l], j); if (life[i] <= 0) sp[j + 1] = -99; } sg.attributes.position.needsUpdate = sg.attributes.color.needsUpdate = true;
    core.rotation.y += dt * 3; composer.render(); onframe();
  }
  requestAnimationFrame(frame); document.addEventListener('visibilitychange', () => { visible = !document.hidden; last = performance.now(); });

  let token = 0; const glide = (to, ms, id) => new Promise(done => { const from = hero.position.x, t0 = performance.now(); (function go(t) { if (id !== token) return done(); const f = clamp((t - t0) / ms); hero.position.x = mix(from, to, f); f < 1 ? requestAnimationFrame(go) : done(); })(t0); });
  return {
    resize, set onframe(f) { onframe = f; }, get mode() { return mode; }, get at() { return sprog; },
    film(p) { mode = 'film'; prog = p; }, desk() { mode = 'desk'; }, run(on) { running = on; last = performance.now(); },
    /** Screen position under gate i (or above it, or at its rim). */
    anchor(i, y = -2.5) { A.set(gx(i), y, 0).project(cam); return [(A.x + 1) / 2 * W, (1 - A.y) / 2 * H]; },
    /** Send one message through. levels[i]: 0 clear, 1 concern, 2 stopped. onLayer(i) fires as each gate is reached. */
    get busy() { return busy; },
    async play(levels, onLayer = () => { }) {
      const id = ++token; busy = true; gates.forEach(g => { g.want = .06; g.tint.set(BRASS); g.glow = .35; }); hero.visible = true; hero.scale.setScalar(1); hero.position.set(gx(mode === 'film' ? -.6 : -1.1), 0, 0); paint(GOOD);
      const speed = calm ? 0 : 1; if (speed) await wait(180);
      for (let i = 0; i < 5; i++) { const stop = levels[i] === 2; if (!stop) gates[i].want = 1; await glide(gx(i) - (stop ? .34 : 0), 330 * speed, id); if (id !== token) return; onLayer(i);
        if (stop) { gates[i].tint.set(BAD); gates[i].glow = 1.9; gates[i].want = 0; burst(gx(i), 0, 0, 150, 1.5); hero.visible = false; if (speed) await wait(900); break; }
        gates[i].tint.set(levels[i] ? BRASS : GOOD); gates[i].glow = levels[i] ? 1.6 : .8; if (levels[i]) paint(BRASS); }
      if (hero.visible) { await glide(gx(6), 520 * speed, id); hero.visible = false; }
      if (id !== token) return; if (speed) await wait(1600); if (id !== token) return; busy = false; gates.forEach(g => g.glow = .5);
    },
  };
}
