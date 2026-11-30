import { ringSVG, splashOwl } from "./owl.js";

const EASE = "cubic-bezier(.4,0,.2,1)";
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const animate = (el, keyframes, options) => el.animate(keyframes, { fill: "both", easing: EASE, ...options });

function buildSplash(root) {
    root.innerHTML = `
        <canvas class="particles"></canvas>
        <div class="grid-bg"></div>
        <div class="splash-center">
            <div class="emblem">
                <div class="owl-wrap"><div class="glow"></div>${splashOwl()}</div>
                ${ringSVG("splash-ring")}
            </div>
            <div class="words">
                <div class="wordmark">Vigilon</div>
                <div class="tag">Rampart</div>
            </div>
        </div>
        <div class="splash-status"><span class="txt"></span><span class="count"></span></div>`;
    root.hidden = false;
    const q = (sel) => root.querySelector(sel);
    return {
        root,
        grid: q(".grid-bg"),
        owlWrap: q(".owl-wrap"),
        glow: q(".glow"),
        fill: q(".owl-fill"),
        trace: q(".trace"),
        anchors: q(".anchors"),
        dot: q(".dot"),
        outline: q(".owl-fill .sil"),
        eyes: [...root.querySelectorAll(".owl-fill .eye")],
        ring: q(".splash-ring"),
        segs: [...root.querySelectorAll(".splash-ring .seg")],
        words: q(".words"),
        status: q(".splash-status"),
        text: q(".splash-status .txt"),
        count: q(".splash-status .count"),
        canvas: q(".particles"),
    };
}

function startParticles(canvas, still) {
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.scale(dpr, dpr);
    const dots = Array.from({ length: 50 }, () => ({
        x: Math.random() * w, y: Math.random() * h, r: Math.random() * 1.4 + 0.4,
        v: Math.random() * 0.2 + 0.05, a: Math.random() * 0.4 + 0.1,
    }));
    let running = true;
    (function frame() {
        ctx.clearRect(0, 0, w, h);
        for (const d of dots) {
            if (!still) { d.y -= d.v; if (d.y < -4) { d.y = h + 4; d.x = Math.random() * w; } }
            ctx.beginPath(); ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
            ctx.fillStyle = `rgba(169,155,255,${d.a})`; ctx.fill();
        }
        if (running && !still) requestAnimationFrame(frame);
    })();
    return () => { running = false; };
}

function runTraceLight(s, duration) {
    const length = s.outline.getTotalLength();
    const t0 = performance.now();
    return new Promise((resolve) => {
        (function tick(now) {
            const t = Math.min(1, (now - t0) / duration);
            const p = s.outline.getPointAtLength(length * (1 - (1 - t) ** 2));
            s.dot.setAttribute("cx", p.x); s.dot.setAttribute("cy", p.y);
            s.dot.style.opacity = t < 0.9 ? 1 : (1 - t) * 10;
            if (t < 1) requestAnimationFrame(tick); else resolve();
        })(t0);
    });
}

export async function playSplash({ root, steps, landIn, appEl, reduceMotion }) {
    const s = buildSplash(root);
    const stopParticles = startParticles(s.canvas, reduceMotion);
    const rm = reduceMotion;

    animate(s.status, [{ opacity: 0 }, { opacity: 1 }], { duration: rm ? 1 : 400 });
    if (!rm) {
        animate(s.grid, [{ opacity: 0 }, {opacity: 1 }], { duration: 500 });
        const draw = (sel, duration, delay) => s.trace.querySelectorAll(sel).forEach((el) => animate(el, [{ strokeDashoffset: 1.05 }, { strokeDashoffset: 0 }], { duration, delay, easing: "cubic-bezier(.5,0,.3,1)"}));
        draw(".t-body", 1000, 0);
        draw(".t-eye", 500, 300);
        draw(".t-wing", 600, 380);
        draw(".t-seam", 400, 600);
        draw(".t-beak", 350, 650);
        [...s.anchors.children].forEach((el, i) => animate(el, [{ opacity: 0 }, { opacity: 1 }], { duration: 200, delay: 80 + i * 70 }));
        await runTraceLight(s, 1000);
        await wait(150);
    }

    animate(s.fill, [{ opacity: 0 }, { opacity: 1 }], { duration: rm ? 200 : 450 });
    animate(s.glow, [{ opacity: 0 }, { opacity: 1 }], { duration: rm ? 200 : 700 });
    if (!rm) {
        animate(s.trace, [{ opacity: 1 }, { opacity: 0 }], { duration: 450, delay: 200 });
        animate(s.anchors, [{ opacity: 1 }, { opacity: 0 }], { duration: 300 });
        animate(s.grid, [{ opacity: 1 }, { opacity: 0.35 }], { duration: 600 });
    }
    animate(s.words, [{ opacity: 0, transform: "translateY(6px)" }, { opacity: 1, transform:"none" }], { duration: rm ? 200 : 500, delay: rm ? 0 : 150 });

    let failed = 0;
    for (let i = 0; i < steps.length; i++) {
        s.text.classList.remove("warn");
        s.text.textContent = `${steps[i].label}…`;
        s.count.textContent = `${i + 1}/${steps.length}`;
        const started = performance.now();
        try {
            await steps[i].run();
        } catch (err) {
            failed++;
            s.segs[i].classList.add("warn");
            s.text.classList.add("warn");
            s.text.textContent = steps[i].failLabel || err.message;
        }
        const elapsed = performance.now() - started;
        if (elapsed < 350) await wait(350 - elapsed);
        animate(s.segs[i], [{ strokeDashoffset: 1.05 }, { strokeDashoffset: 0 }], { duration: rm ? 1 : 380 });
        if (s.segs[i].classList.contains("warn")) await wait(900);
    }
    s.text.textContent = failed ? `Ready · ${failed} problem${failed > 1 ? "s" : ""}` : "Ready";
    await wait(200);

    if (!rm) {
        s.eyes.forEach((eye) => eye.animate(
            [{ transform: "scaleY(1)" }, { transform: "scaleY(.08)", offset: 0.45 }, {transform: "scaleY(1)" }],
            { duration: 300, easing: "ease-in-out"  }));
        await wait(550);
    }

    const slot = await landIn();
    appEl.hidden = false;

    if (rm || !slot) {
        await Promise.all([
            animate(s.root, [{ opacity: 1 }, { opacity: 0 }], { duration: 300 }).finished,
            animate(appEl, [{ opacity: 0 }, { opacity: 1 }], { duration: 300 }).finished,
        ]);
    } else {
        slot.classList.add("landing");
        const from = s.ring.getBoundingClientRect();
        const to = slot.getBoundingClientRect();
        const dx = to.left + to.width / 2 - (from.left + from.width / 2);
        const dy = to.top + to.height / 2 - (from.top + from.height / 2);
        const scale = to.width / from.width;

        s.segs.forEach((seg) => { if (!seg.classList.contains("warn")) seg.classList.add("ok"); });
        animate(s.ring, [{ transform: "none" }, { transform: `translate(${dx}px, ${dy}px) scale(${scale})` }], { duration: 760, easing: "cubic-bezier(.65,0,.25,1)" });
        animate(s.owlWrap, [{ transform: "scale(1)", opacity: 1 }, { transform: "scale(4.5)", opacity: 0 }], { duration: 620, easing: "cubic-bezier(.55,0,.8,.2)" });
        animate(s.words, [{ opacity: 1 }, { opacity: 0 }], { duration: 220 });
        animate(s.status, [{ opacity: 1 }, { opacity: 0 }], { duration: 220 });
        animate(s.grid, [{ opacity: 0.35 }, { opacity: 0 }], { duration: 400 });
        animate(appEl, [{ opacity: 0 }, { opacity: 1 }], { duration: 450, delay: 320 });
        animate(s.root, [{ backgroundColor: "var(--bg)" }, { backgroundColor: "transparent" }], { duration: 450, delay: 320 });
        await wait(780);
        slot.classList.remove("landing");
        slot.querySelector(".ring-text")?.animate(
            [{ opacity: 0, transform: "scale(.94)" }, { opacity: 1, transform: "none" }], { duration: 320, easing: EASE });
    }

    stopParticles();
    appEl.getAnimations().forEach((a) => a.cancel());
    root.hidden = true;
    root.innerHTML = "";
    return failed;
}
