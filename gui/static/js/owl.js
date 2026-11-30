export const OWL = {
    viewBox: "150 90 480 590",
    body: "M248,102 L389,180 L529,102 L611,322 C616,338 612,350 604,364 C560,440 470,550 389,663 C308,550 218,440 174,364 C166,350 162,338 167,322 Z",
    head: "M248,102 L389,180 L529,102 L611,322 L613,340 L165,340 L167,322 Z",
    chest: "M230,341 C300,368 370,430 382,532 Q389,548 396,532 C408,430 478,368 548,341 Z",
    wingL: "M230,342 C300,368 370,430 382,532 C330,500 262,430 230,342 Z",
    wingR: "M548,342 C478,368 408,430 396,532 C448,500 516,430 548,342 Z",
    seam: "M389,505 C384,560 378,610 383,655",
    beak: "M360,356 L418,356 L389,406 Z",
    eyes: [[301, 283], [477, 283]],
    eyeR: 49,
    anchors: [[248, 102], [389, 180], [529, 102], [611, 322], [604, 364], [389, 663], [174, 364], [167, 322]],
    handles: [[[604, 364], [560, 440]], [[389, 663], [470, 550]], [[389, 663], [308, 550]], [[174, 364], [218, 440]]],
};

const INK = "#31276D";

export function owlFillMarkup() {
    return `
    <path class="sil" d="${OWL.body}" fill="#3E3289"/>
    <path d="${OWL.head}" fill="#4B3F94"/>
    <path d="${OWL.chest}" fill="#4B3F94"/>
    <path d="${OWL.wingL}" fill="#574BA1"/>
    <path d="${OWL.wingR}" fill="#574BA1"/>
    <path d="${OWL.seam}" fill="none" stroke="${INK}" stroke-width="3" stroke-linecap="round"/>
    <path d="${OWL.body}" fill="none" stroke="${INK}" stroke-width="4" stroke-linejoin="round"/>
    ${OWL.eyes.map(([x, y]) => `<circle class="eye" cx="${x}" cy="${y}" r="${OWL.eyeR}" fill="#fff" stroke="${INK}" stroke-width="4"/>`).join("")}
    <path d="${OWL.beak}" fill="#fff" stroke="${INK}" stroke-width="4" stroke-linejoin="round"/>`;
}

export function owlMark(className = "owl-mark") {
    return `<svg class="${className}" viewBox="${OWL.viewBox}" aria-hidden="true">${owlFillMarkup()}</svg>`;
}

export function splashOwl() {
    const trace = (d, cls) => `<path class="${cls}" pathLength="1" d="${d}"/>`;
    const anchors = OWL.handles.map(([[x1, y1], [x2, y2]]) => `<g><line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"/><circle cx="${x2}" cy="${y2}" r="6"/></g>`).join("") + OWL.anchors.map(([x, y]) => `<rect x="${x - 8}" y="${y - 8}" width="16" height="16"/>`).join("");
    return `
    <svg viewBox="${OWL.viewBox}" role="img" aria-label="Vigilon">
        <defs><radialGradient id="dotg"><stop offset="0" stop-color="#fff"/><stop offset=".35"
        stop-color="#A99BFF"/><stop offset="1" stop-color="#A99BFF" stop-opacity="0"/></radialGradient></defs>
        <g class="owl-fill">${owlFillMarkup()}</g>
        <g class="trace">
            ${trace(OWL.body, "t-body")}
            ${trace(OWL.wingL, "t-wing")}
            ${trace(OWL.wingR, "t-wing")}
            ${trace(OWL.seam, "t-seam")}
            ${OWL.eyes.map(([x, y]) => `<circle class="t-eye" pathLength="1" cx="${x}" cy="${y}" r="${OWL.eyeR}"/>`).join("")}
            ${trace(OWL.beak, "t-beak")}
        </g>
        <g class="anchors">${anchors}</g>
        <circle class="dot" r="26" fill="url(#dotg)" cx="248" cy="102"/>
    </svg>`;
}

export function ringSVG(extraClass = "") {
    const R = 88;
    const point = (deg) => {
        const rad = (deg * Math.PI) / 180;
        return `${(100 + R * Math.cos(rad)).toFixed(2)},${(100 + R * Math.sin(rad)).toFixed(2)}`;
    };
    let arcs = "";
    for (let i = 0; i < 4; i++) {
        const start = -90 + i * 90 + 6;
        const d = `M${point(start)} A${R},${R} 0 0 1 ${point(start + 78)}`;
        arcs += `<path class="track" d="${d}"/><path class="seg" data-i="${i}" pathLength="1" d="${d}"/>`;
    }
    return `
        <svg class="ring ${extraClass}" viewBox="0 0 200 200" aria-hidden="true">
            <circle class="ticks" cx="100" cy="100" r="97"/>
            <circle class="inner" cx="100" cy="100" r="78"/>
            ${arcs}
        </svg>`;
}