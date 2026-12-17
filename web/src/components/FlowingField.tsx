"use client";

import { useEffect, useRef } from "react";

/**
 * Flowing topographic dot-wave canvas inspired by Railway's dark horizon field.
 * Renders smoothly at 60fps and pauses cleanly under prefers-reduced-motion.
 */
export function FlowingField() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    let rafId = 0;
    let width = 0;
    let height = 0;

    function resize() {
      if (!canvas || !ctx) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = canvas.clientWidth;
      height = canvas.clientHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    resize();
    window.addEventListener("resize", resize);

    let t = 0;
    const cols = 108;
    const rows = 36;

    function renderFrame() {
      if (!ctx) return;
      ctx.clearRect(0, 0, width, height);

      const xStep = width / (cols - 1);
      const baseTop = height * 0.14;
      const ySpan = height * 0.78;

      for (let r = 0; r < rows; r++) {
        const depth = r / (rows - 1); // 0 = far ridge, 1 = foreground
        const rowBaseY = baseTop + depth * ySpan;

        for (let c = 0; c < cols; c++) {
          const nx = c / cols;
          const x = c * xStep;

          // Multi-harmonic flowing mountain/wave contour
          const wave1 = Math.sin(nx * 5.2 + t * 0.55 + depth * 2.1) * (42 * (1 - depth * 0.35));
          const wave2 = Math.cos(nx * 10.5 - t * 0.38 + depth * 3.4) * 18;
          const wave3 = Math.sin((nx + depth) * 7.8 + t * 0.25) * 14;
          const y = rowBaseY + wave1 + wave2 + wave3;

          // Fade cleanly near top, bottom, and edges
          const edgeFade = Math.sin(Math.PI * nx);
          const crestHighlight = Math.max(0, 1 - Math.abs(depth - 0.32) * 1.9);
          const alpha = Math.max(0.03, Math.min(0.42, (0.08 + crestHighlight * 0.24) * (0.4 + 0.6 * edgeFade)));
          const radius = 0.85 + depth * 0.75;

          ctx.fillStyle =
            crestHighlight > 0.45
              ? `rgba(155, 152, 172, ${alpha.toFixed(3)})`
              : `rgba(128, 126, 145, ${(alpha * 0.78).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(x, y, radius, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    function loop() {
      t += 0.016;
      renderFrame();
      rafId = window.requestAnimationFrame(loop);
    }

    if (reduceMotion) {
      renderFrame();
    } else {
      rafId = window.requestAnimationFrame(loop);
    }

    return () => {
      window.removeEventListener("resize", resize);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 h-full w-full opacity-90"
    />
  );
}
