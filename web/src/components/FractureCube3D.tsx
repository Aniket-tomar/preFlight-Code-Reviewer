"use client";

import { useEffect, useRef, useState } from "react";
import { RotateCcw, ShieldAlert, ShieldCheck } from "lucide-react";

interface Vec3 {
  x: number;
  y: number;
  z: number;
}

interface Cubie {
  gx: number;
  gy: number;
  gz: number;
  texture: "gloss" | "knurled" | "brushed";
  alertTag?: { code: string; status: string; tone: "critical" | "amber" | "emerald" };
}

const CUBIES: Cubie[] = [];
for (let gx = -1; gx <= 1; gx++) {
  for (let gy = -1; gy <= 1; gy++) {
    for (let gz = -1; gz <= 1; gz++) {
      const hash = Math.abs(gx * 7 + gy * 13 + gz * 19) % 3;
      const texture = hash === 0 ? "knurled" : hash === 1 ? "gloss" : "brushed";
      let alertTag: Cubie["alertTag"];
      if (gx === 1 && gy === -1 && gz === 1) {
        alertTag = { code: "SEC-WEBHOOK-UNSIGNED", status: "INTERCEPTED", tone: "critical" };
      } else if (gx === -1 && gy === 1 && gz === 1) {
        alertTag = { code: "PY-SQL-INJECTION", status: "AST ISOLATED", tone: "amber" };
      } else if (gx === 0 && gy === 0 && gz === 1) {
        alertTag = { code: "47 INVARIANTS", status: "FLIGHT READY", tone: "emerald" };
      }
      CUBIES.push({ gx, gy, gz, texture, alertTag });
    }
  }
}

function rotateX(v: Vec3, a: number): Vec3 {
  const c = Math.cos(a);
  const s = Math.sin(a);
  return { x: v.x, y: v.y * c - v.z * s, z: v.y * s + v.z * c };
}

function rotateY(v: Vec3, a: number): Vec3 {
  const c = Math.cos(a);
  const s = Math.sin(a);
  return { x: v.x * c + v.z * s, y: v.y, z: -v.x * s + v.z * c };
}

function rotateZ(v: Vec3, a: number): Vec3 {
  const c = Math.cos(a);
  const s = Math.sin(a);
  return { x: v.x * c - v.y * s, y: v.x * s + v.y * c, z: v.z };
}

function sub(a: Vec3, b: Vec3): Vec3 {
  return { x: a.x - b.x, y: a.y - b.y, z: a.z - b.z };
}

function cross(a: Vec3, b: Vec3): Vec3 {
  return {
    x: a.y * b.z - a.z * b.y,
    y: a.z * b.x - a.x * b.z,
    z: a.x * b.y - a.y * b.x,
  };
}

function normalize(v: Vec3): Vec3 {
  const len = Math.hypot(v.x, v.y, v.z) || 1;
  return { x: v.x / len, y: v.y / len, z: v.z / len };
}

function dot(a: Vec3, b: Vec3): number {
  return a.x * b.x + a.y * b.y + a.z * b.z;
}

const FACE_INDICES: [number, number, number, number][] = [
  [0, 1, 2, 3], // -Z
  [5, 4, 7, 6], // +Z
  [4, 0, 3, 7], // -X
  [1, 5, 6, 2], // +X
  [4, 5, 1, 0], // -Y
  [3, 2, 6, 7], // +Y
];

/**
 * Interactive 3D Obsidian Stress-Test Monolith inspired by Resend's tactile 3D cube
 * combined with preFlight's "Break It Till You Make It" fracture mechanics.
 */
export function FractureCube3D({
  fractured,
  onToggleFracture,
}: {
  fractured: boolean;
  onToggleFracture: () => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const fracturedRef = useRef(fractured);
  const [hoveredBlock, setHoveredBlock] = useState<number | null>(null);

  useEffect(() => {
    fracturedRef.current = fractured;
  }, [fractured]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

    let width = 520;
    let height = 520;
    let rafId = 0;

    let rotX = -0.52;
    let rotY = 0.66;
    const rotZ = 0.14;
    let velX = 0;
    let velY = 0.0035;
    let isDragging = false;
    let dragMoved = false;
    let lastPX = 0;
    let lastPY = 0;
    let pointerX = -999;
    let pointerY = -999;
    let fractureAmt = fracturedRef.current ? 1 : 0;
    let pulseTime = 0;

    function resize() {
      if (!canvas || !ctx) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = canvas.getBoundingClientRect();
      width = Math.max(280, rect.width);
      height = Math.max(280, rect.height);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    resize();
    window.addEventListener("resize", resize);

    function onPointerDown(e: PointerEvent) {
      isDragging = true;
      dragMoved = false;
      lastPX = e.clientX;
      lastPY = e.clientY;
      canvas?.setPointerCapture(e.pointerId);
    }

    function onPointerMove(e: PointerEvent) {
      if (!canvas) return;
      const rect = canvas.getBoundingClientRect();
      pointerX = e.clientX - rect.left;
      pointerY = e.clientY - rect.top;

      if (isDragging) {
        const dx = e.clientX - lastPX;
        const dy = e.clientY - lastPY;
        if (Math.abs(dx) + Math.abs(dy) > 3) dragMoved = true;
        velY = dx * 0.0075;
        velX = dy * 0.0075;
        rotY += velY;
        rotX = Math.max(-1.35, Math.min(1.35, rotX + velX));
        lastPX = e.clientX;
        lastPY = e.clientY;
      }
    }

    function onPointerUp(e: PointerEvent) {
      if (isDragging && !dragMoved) {
        onToggleFracture();
      }
      isDragging = false;
      try {
        canvas?.releasePointerCapture(e.pointerId);
      } catch {
        // Ignore if not captured
      }
    }

    function onPointerLeave() {
      pointerX = -999;
      pointerY = -999;
    }

    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", onPointerUp);
    canvas.addEventListener("pointerleave", onPointerLeave);

    const keyLight = normalize({ x: -0.55, y: -0.75, z: 0.85 });
    const rimLight = normalize({ x: 0.8, y: -0.35, z: 0.45 });

    function pointInQuad(px: number, py: number, pts: { x: number; y: number }[]): boolean {
      let inside = false;
      for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
        const xi = pts[i].x, yi = pts[i].y;
        const xj = pts[j].x, yj = pts[j].y;
        const intersect = yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi + 1e-6) + xi;
        if (intersect) inside = !inside;
      }
      return inside;
    }

    function render() {
      if (!ctx) return;
      ctx.clearRect(0, 0, width, height);

      pulseTime += 0.02;
      const targetFracture = fracturedRef.current ? 1 : 0;
      fractureAmt += (targetFracture - fractureAmt) * 0.11;

      if (!isDragging && !reduceMotion) {
        velX *= 0.94;
        velY = velY * 0.96 + 0.0032 * 0.04;
        rotY += velY;
        rotX += velX;
      }

      const cx = width * 0.5;
      const cy = height * 0.5;
      const scaleBase = Math.min(width, height) * 0.132;
      const fov = 560;

      // Subtle diagonal floor light beam under cube (like Resend video)
      const beamGrad = ctx.createRadialGradient(cx, cy + scaleBase * 1.9, 8, cx, cy + scaleBase * 1.9, scaleBase * 2.8);
      beamGrad.addColorStop(0, fracturedRef.current ? "rgba(16, 185, 129, 0.14)" : "rgba(255, 255, 255, 0.09)");
      beamGrad.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = beamGrad;
      ctx.beginPath();
      ctx.ellipse(cx, cy + scaleBase * 1.95, scaleBase * 2.5, scaleBase * 0.62, -0.18, 0, Math.PI * 2);
      ctx.fill();

      // Internal glowing core when fractured
      if (fractureAmt > 0.04) {
        const coreR = scaleBase * (0.65 + fractureAmt * 0.95);
        const coreGrad = ctx.createRadialGradient(cx, cy, 2, cx, cy, coreR);
        coreGrad.addColorStop(0, `rgba(52, 211, 153, ${(0.34 * fractureAmt).toFixed(3)})`);
        coreGrad.addColorStop(0.5, `rgba(255, 255, 255, ${(0.08 * fractureAmt).toFixed(3)})`);
        coreGrad.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.fillStyle = coreGrad;
        ctx.beginPath();
        ctx.arc(cx, cy, coreR, 0, Math.PI * 2);
        ctx.fill();
      }

      function project(v: Vec3): { x: number; y: number; z: number } {
        const zCam = v.z + 7.2;
        const p = fov / (fov + zCam * scaleBase * 0.42);
        return {
          x: cx + v.x * scaleBase * p,
          y: cy + v.y * scaleBase * p,
          z: v.z,
        };
      }

      interface DrawFace {
        cubieIdx: number;
        cubie: Cubie;
        pts: { x: number; y: number; z: number }[];
        avgZ: number;
        normal: Vec3;
        center2D: { x: number; y: number };
      }

      const drawFaces: DrawFace[] = [];
      const tagAnchors: { cubie: Cubie; x: number; y: number; z: number }[] = [];

      const half = 0.455; // Slight beveled gap between cubies
      const gap = 0.98 + fractureAmt * 0.68;

      CUBIES.forEach((cubie, idx) => {
        const wobble =
          fractureAmt *
          0.09 *
          Math.sin(pulseTime * 1.7 + cubie.gx * 1.9 + cubie.gy * 2.3 + cubie.gz * 1.3);
        const ox = cubie.gx * (gap + wobble);
        const oy = cubie.gy * (gap + wobble);
        const oz = cubie.gz * (gap + wobble);

        const localVerts: Vec3[] = [
          { x: ox - half, y: oy - half, z: oz - half },
          { x: ox + half, y: oy - half, z: oz - half },
          { x: ox + half, y: oy + half, z: oz - half },
          { x: ox - half, y: oy + half, z: oz - half },
          { x: ox - half, y: oy - half, z: oz + half },
          { x: ox + half, y: oy - half, z: oz + half },
          { x: ox + half, y: oy + half, z: oz + half },
          { x: ox - half, y: oy + half, z: oz + half },
        ];

        const worldVerts = localVerts.map((v) => rotateZ(rotateX(rotateY(v, rotY), rotX), rotZ));
        const projVerts = worldVerts.map(project);

        if (cubie.alertTag && fractureAmt > 0.42) {
          const cWorld = rotateZ(rotateX(rotateY({ x: ox, y: oy, z: oz }, rotY), rotX), rotZ);
          const cProj = project(cWorld);
          tagAnchors.push({ cubie, x: cProj.x, y: cProj.y, z: cWorld.z });
        }

        for (const [a, b, c, d] of FACE_INDICES) {
          const va = worldVerts[a];
          const vb = worldVerts[b];
          const vc = worldVerts[c];
          const normal = normalize(cross(sub(vb, va), sub(vc, va)));

          // Back-face culling against camera ray (camera looks toward -Z from +Z)
          const faceCenter = {
            x: (va.x + vc.x) * 0.5,
            y: (va.y + vc.y) * 0.5,
            z: (va.z + vc.z) * 0.5,
          };
          const toCam = normalize({ x: -faceCenter.x, y: -faceCenter.y, z: 6.5 - faceCenter.z });
          if (dot(normal, toCam) <= 0.02) continue;

          const pts = [projVerts[a], projVerts[b], projVerts[c], projVerts[d]];
          const avgZ = (worldVerts[a].z + worldVerts[b].z + worldVerts[c].z + worldVerts[d].z) * 0.25;
          drawFaces.push({
            cubieIdx: idx,
            cubie,
            pts,
            avgZ,
            normal,
            center2D: {
              x: (pts[0].x + pts[2].x) * 0.5,
              y: (pts[0].y + pts[2].y) * 0.5,
            },
          });
        }
      });

      // Painter's algorithm sort (back to front)
      drawFaces.sort((f1, f2) => f1.avgZ - f2.avgZ);

      // Detect front-most hovered cubie
      let topHover: number | null = null;
      if (pointerX >= 0 && pointerY >= 0) {
        for (let i = drawFaces.length - 1; i >= 0; i--) {
          if (pointInQuad(pointerX, pointerY, drawFaces[i].pts)) {
            topHover = drawFaces[i].cubieIdx;
            break;
          }
        }
      }
      setHoveredBlock((prev) => (prev === topHover ? prev : topHover));

      // Draw faces with machined obsidian lighting & micro-textures
      for (const face of drawFaces) {
        const kd = Math.max(0, dot(face.normal, keyLight));
        const rd = Math.max(0, dot(face.normal, rimLight));
        const isHovered = topHover === face.cubieIdx;

        let baseLum = 10 + kd * 28 + Math.pow(rd, 3) * 26;
        if (face.cubie.texture === "gloss") {
          baseLum = 7 + Math.pow(kd, 1.8) * 38 + Math.pow(rd, 5) * 44;
        } else if (face.cubie.texture === "knurled") {
          baseLum = 13 + kd * 22;
        }
        if (isHovered) baseLum += 20;

        const v = Math.min(82, Math.round(baseLum));
        const p = face.pts;

        ctx.beginPath();
        ctx.moveTo(p[0].x, p[0].y);
        ctx.lineTo(p[1].x, p[1].y);
        ctx.lineTo(p[2].x, p[2].y);
        ctx.lineTo(p[3].x, p[3].y);
        ctx.closePath();

        // Directional face gradient for anodized hardware feel
        const grad = ctx.createLinearGradient(p[0].x, p[0].y, p[2].x, p[2].y);
        grad.addColorStop(0, `rgb(${Math.min(115, v + 14)}, ${Math.min(115, v + 14)}, ${Math.min(120, v + 17)})`);
        grad.addColorStop(1, `rgb(${Math.max(4, v - 8)}, ${Math.max(4, v - 8)}, ${Math.max(6, v - 6)})`);
        ctx.fillStyle = grad;
        ctx.fill();

        // Knurled carbon dot matrix or brushed lines on face
        if (face.cubie.texture === "knurled") {
          ctx.fillStyle = `rgba(255, 255, 255, ${(0.06 + kd * 0.11).toFixed(3)})`;
          const steps = 5;
          for (let u = 1; u < steps; u++) {
            for (let w = 1; w < steps; w++) {
              const fu = u / steps;
              const fw = w / steps;
              const topX = p[0].x + (p[1].x - p[0].x) * fu;
              const topY = p[0].y + (p[1].y - p[0].y) * fu;
              const botX = p[3].x + (p[2].x - p[3].x) * fu;
              const botY = p[3].y + (p[2].y - p[3].y) * fu;
              const dx = topX + (botX - topX) * fw;
              const dy = topY + (botY - topY) * fw;
              ctx.fillRect(dx - 0.7, dy - 0.7, 1.4, 1.4);
            }
          }
        } else if (face.cubie.texture === "brushed") {
          ctx.strokeStyle = `rgba(255, 255, 255, ${(0.035 + kd * 0.06).toFixed(3)})`;
          ctx.lineWidth = 0.75;
          for (let u = 1; u < 5; u++) {
            const fu = u / 5;
            ctx.beginPath();
            ctx.moveTo(p[0].x + (p[1].x - p[0].x) * fu, p[0].y + (p[1].y - p[0].y) * fu);
            ctx.lineTo(p[3].x + (p[2].x - p[3].x) * fu, p[3].y + (p[2].y - p[3].y) * fu);
            ctx.stroke();
          }
        }

        // Specular beveled edge stroke
        const edgeAlpha = isHovered
          ? 0.62
          : fractureAmt > 0.3 && face.cubie.alertTag
          ? 0.45
          : 0.09 + Math.pow(kd, 1.4) * 0.24 + Math.pow(rd, 3) * 0.2;

        if (fractureAmt > 0.3 && face.cubie.alertTag) {
          const tone = face.cubie.alertTag.tone;
          ctx.strokeStyle =
            tone === "critical"
              ? `rgba(248, 113, 113, ${edgeAlpha.toFixed(3)})`
              : tone === "amber"
              ? `rgba(251, 191, 36, ${edgeAlpha.toFixed(3)})`
              : `rgba(52, 211, 153, ${edgeAlpha.toFixed(3)})`;
        } else {
          ctx.strokeStyle = `rgba(255, 255, 255, ${edgeAlpha.toFixed(3)})`;
        }
        ctx.lineWidth = isHovered ? 1.4 : 0.9;
        ctx.stroke();
      }

      // Draw horizontal laser scan ring when fractured
      if (fractureAmt > 0.18) {
        const scanY = cy + Math.sin(pulseTime * 1.6) * scaleBase * 1.45;
        const laserGrad = ctx.createLinearGradient(cx - scaleBase * 2.2, scanY, cx + scaleBase * 2.2, scanY);
        laserGrad.addColorStop(0, "rgba(16, 185, 129, 0)");
        laserGrad.addColorStop(0.5, `rgba(52, 211, 153, ${(0.55 * fractureAmt).toFixed(3)})`);
        laserGrad.addColorStop(1, "rgba(16, 185, 129, 0)");
        ctx.strokeStyle = laserGrad;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(cx - scaleBase * 2.2, scanY);
        ctx.lineTo(cx + scaleBase * 2.2, scanY);
        ctx.stroke();
      }

      // Draw leader-line telemetry callouts on exposed blocks when fractured
      if (fractureAmt > 0.55) {
        const alpha = Math.min(1, (fractureAmt - 0.55) / 0.35);
        ctx.save();
        ctx.globalAlpha = alpha;
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";

        for (const anchor of tagAnchors) {
          const tag = anchor.cubie.alertTag!;
          const goRight = anchor.x >= cx;
          const elbowX = anchor.x + (goRight ? 34 : -34);
          const elbowY = anchor.y - 22;
          const endX = elbowX + (goRight ? 18 : -18);

          const color =
            tag.tone === "critical" ? "#f87171" : tag.tone === "amber" ? "#fbbf24" : "#34d399";

          ctx.strokeStyle = "rgba(255,255,255,0.28)";
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(anchor.x, anchor.y);
          ctx.lineTo(elbowX, elbowY);
          ctx.lineTo(endX, elbowY);
          ctx.stroke();

          ctx.fillStyle = color;
          ctx.beginPath();
          ctx.arc(anchor.x, anchor.y, 2.6, 0, Math.PI * 2);
          ctx.fill();

          const label = `${tag.code} · ${tag.status}`;
          const textW = ctx.measureText(label).width + 14;
          const boxX = goRight ? endX + 4 : endX - textW - 4;
          const boxY = elbowY - 11;

          ctx.fillStyle = "rgba(9, 9, 11, 0.92)";
          ctx.strokeStyle = "rgba(255, 255, 255, 0.16)";
          ctx.beginPath();
          ctx.roundRect(boxX, boxY, textW, 22, 5);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = color;
          ctx.fillText(label, boxX + 7, boxY + 14.5);
        }
        ctx.restore();
      }

      rafId = window.requestAnimationFrame(render);
    }

    rafId = window.requestAnimationFrame(render);

    return () => {
      window.removeEventListener("resize", resize);
      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", onPointerUp);
      canvas.removeEventListener("pointerleave", onPointerLeave);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [onToggleFracture]);

  return (
    <div className="relative flex w-full flex-col items-center justify-center select-none">
      <div
        data-cursor={fractured ? "Seal monolith" : "Fracture core"}
        data-cursor-key="B"
        className="relative aspect-square w-full max-w-[540px]"
      >
        <canvas
          ref={canvasRef}
          aria-label="Interactive 3D obsidian stress-test cube — drag to rotate or click to fracture"
          className="h-full w-full touch-none"
        />
      </div>

      {/* Tactile hardware control bar under the 3D monolith */}
      <div className="mt-2 inline-flex items-center gap-2 rounded-full border border-white/10 bg-[#0b0b0d]/90 p-1 pl-3.5 text-xs backdrop-blur-md shadow-[inset_0_1px_0_rgba(255,255,255,0.1)]">
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-zinc-400 tabular-nums">
          {fractured ? (
            <>
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" strokeWidth={1.6} />
              <span className="text-zinc-200">Core fractured · 3 vectors exposed</span>
            </>
          ) : (
            <>
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" strokeWidth={1.6} />
              <span>
                {hoveredBlock !== null
                  ? `Module #${String(hoveredBlock + 1).padStart(2, "0")} · Sealed`
                  : "Drag to spin · Click to break"}
              </span>
            </>
          )}
        </span>

        <button
          type="button"
          onClick={onToggleFracture}
          data-cursor={fractured ? "Seal monolith" : "Trigger stress fracture"}
          data-cursor-key="B"
          className="inline-flex h-7 items-center gap-1.5 rounded-full border border-white/14 bg-white/[0.07] px-3 text-[11px] font-medium text-white transition-colors hover:border-white/30 hover:bg-white/[0.14]"
        >
          <RotateCcw className="h-3 w-3" strokeWidth={1.6} />
          <span>{fractured ? "Seal core" : "Break it"}</span>
          <kbd className="ml-0.5 rounded border border-white/15 bg-black/60 px-1 font-mono text-[10px] text-zinc-300">
            B
          </kbd>
        </button>
      </div>
    </div>
  );
}
