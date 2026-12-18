"use client";

import { useEffect, useState, useSyncExternalStore } from "react";
import { AnimatePresence, motion, useMotionValue, useSpring } from "motion/react";

function subscribeFinePointer(cb: () => void) {
  const mql = window.matchMedia("(pointer: fine)");
  mql.addEventListener("change", cb);
  return () => mql.removeEventListener("change", cb);
}

const getFinePointerSnapshot = () => window.matchMedia("(pointer: fine)").matches;
const getFinePointerServerSnapshot = () => false;

interface CursorMeta {
  active: boolean;
  label: string;
  shortcut: string;
}

/**
 * Custom navigation-arrow pointer cursor (rounded delta navigator with obsidian fill,
 * crisp white border, click burst ticks, and attached floating HUD pill).
 * Automatically disabled on touch devices.
 */
export function CustomCursor() {
  const enabled = useSyncExternalStore(
    subscribeFinePointer,
    getFinePointerSnapshot,
    getFinePointerServerSnapshot
  );
  const [visible, setVisible] = useState(false);
  const [pressed, setPressed] = useState(false);
  const [clickId, setClickId] = useState(0);
  const [meta, setMeta] = useState<CursorMeta>({ active: false, label: "", shortcut: "" });

  const rawX = useMotionValue(-100);
  const rawY = useMotionValue(-100);

  // Tight, zero-slop spring tracking so the arrow tip feels locked to the hand
  const posX = useSpring(rawX, { stiffness: 1600, damping: 56, mass: 0.18 });
  const posY = useSpring(rawY, { stiffness: 1600, damping: 56, mass: 0.18 });

  useEffect(() => {
    if (!enabled) return;
    document.body.classList.add("has-custom-cursor");

    function onMove(e: MouseEvent) {
      rawX.set(e.clientX);
      rawY.set(e.clientY);
      setVisible(true);

      const target = e.target as HTMLElement | null;
      if (!target) return;

      const annotated = target.closest<HTMLElement>("[data-cursor]");
      if (annotated) {
        setMeta({
          active: true,
          label: annotated.dataset.cursor || "",
          shortcut: annotated.dataset.cursorKey || "",
        });
        return;
      }

      const interactive = target.closest(
        "a, button, [role='button'], label, summary, select, .cursor-pointer"
      );
      if (interactive) {
        setMeta({ active: true, label: "", shortcut: "" });
      } else {
        setMeta((prev) => (prev.active ? { active: false, label: "", shortcut: "" } : prev));
      }
    }

    function onDown() {
      setPressed(true);
      setClickId((n) => n + 1);
    }
    function onUp() {
      setPressed(false);
    }
    function onLeave() {
      setVisible(false);
    }

    window.addEventListener("mousemove", onMove, { passive: true });
    window.addEventListener("mousedown", onDown, { passive: true });
    window.addEventListener("mouseup", onUp, { passive: true });
    document.addEventListener("mouseleave", onLeave);

    return () => {
      document.body.classList.remove("has-custom-cursor");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("mouseup", onUp);
      document.removeEventListener("mouseleave", onLeave);
    };
  }, [enabled, rawX, rawY]);

  if (!enabled) return null;

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-[100] overflow-hidden"
      style={{ opacity: visible ? 1 : 0, transition: "opacity 120ms ease" }}
    >
      <motion.div
        style={{ x: posX, y: posY }}
        className="fixed top-0 left-0"
      >
        {/* Subtle radial click-spark rays around the arrow tip */}
        <AnimatePresence>
          {clickId > 0 && (
            <motion.svg
              key={clickId}
              width="28"
              height="28"
              viewBox="0 0 28 28"
              initial={{ opacity: 0.9, scale: 0.6 }}
              animate={{ opacity: 0, scale: 1.25 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.32, ease: "easeOut" }}
              className="absolute -top-3.5 -left-3.5 overflow-visible"
            >
              <line x1="14" y1="3" x2="14" y2="7" stroke="#ffffff" strokeWidth="1.6" strokeLinecap="round" />
              <line x1="3" y1="14" x2="7" y2="14" stroke="#ffffff" strokeWidth="1.6" strokeLinecap="round" />
              <line x1="6" y1="6" x2="9" y2="9" stroke="#ffffff" strokeWidth="1.6" strokeLinecap="round" />
            </motion.svg>
          )}
        </AnimatePresence>

        {/* Rounded Navigation Pointer Arrow (hotspot anchored at tip ~3,3) */}
        <motion.svg
          width="26"
          height="26"
          viewBox="0 0 26 26"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          animate={{
            scale: pressed ? 0.88 : meta.active ? 1.08 : 1,
            rotate: pressed ? -4 : 0,
          }}
          transition={{ type: "spring", stiffness: 620, damping: 28 }}
          className="-mt-[3px] -ml-[3px] drop-shadow-[0_4px_10px_rgba(0,0,0,0.65)]"
        >
          <path
            d="M4.4 3.0C3.3 2.5 2.2 3.6 2.7 4.7L10.1 22.1C10.6 23.3 12.3 23.2 12.7 21.9L14.8 15.6C15.0 15.1 15.4 14.7 15.9 14.5L22.2 12.4C23.5 12.0 23.6 10.3 22.4 9.8L4.4 3.0Z"
            fill="#141417"
            stroke="#FFFFFF"
            strokeWidth="1.85"
            strokeLinejoin="round"
          />
          {meta.active && (
            <circle cx="12.2" cy="12.2" r="1.7" fill="#34d399" />
          )}
        </motion.svg>

        {/* Attached Navigation Label Pill */}
        <AnimatePresence>
          {meta.label && (
            <motion.div
              initial={{ opacity: 0, scale: 0.92, x: 16, y: 2 }}
              animate={{ opacity: 1, scale: 1, x: 20, y: 4 }}
              exit={{ opacity: 0, scale: 0.94, x: 16, y: 2 }}
              transition={{ duration: 0.14, ease: "easeOut" }}
              className="flex items-center gap-1.5 whitespace-nowrap rounded-full border border-white/18 bg-[#111114]/95 px-2.5 py-1 text-[11px] font-medium text-zinc-100 shadow-[0_12px_28px_rgba(0,0,0,0.85),inset_0_1px_0_rgba(255,255,255,0.16)] backdrop-blur-md"
            >
              <span>{meta.label}</span>
              {meta.shortcut && (
                <kbd className="inline-flex h-4 min-w-4 items-center justify-center rounded border border-white/20 bg-white/[0.09] px-1 font-mono text-[10px] text-white">
                  {meta.shortcut}
                </kbd>
              )}
            </motion.div>
          )}
        </AnimatePresence>
      </motion.div>
    </div>
  );
}
