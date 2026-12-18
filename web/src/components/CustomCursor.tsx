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
  label: string;
  shortcut: string;
}

/**
 * Compact custom pointer cursor with optional floating label pill on [data-cursor] elements.
 * Automatically disabled on touch devices.
 */
export function CustomCursor() {
  const enabled = useSyncExternalStore(
    subscribeFinePointer,
    getFinePointerSnapshot,
    getFinePointerServerSnapshot
  );
  const [visible, setVisible] = useState(false);
  const [meta, setMeta] = useState<CursorMeta>({ label: "", shortcut: "" });

  const rawX = useMotionValue(-100);
  const rawY = useMotionValue(-100);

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
          label: annotated.dataset.cursor || "",
          shortcut: annotated.dataset.cursorKey || "",
        });
      } else {
        setMeta((prev) => (prev.label || prev.shortcut ? { label: "", shortcut: "" } : prev));
      }
    }

    function onLeave() {
      setVisible(false);
    }

    window.addEventListener("mousemove", onMove, { passive: true });
    document.addEventListener("mouseleave", onLeave);

    return () => {
      document.body.classList.remove("has-custom-cursor");
      window.removeEventListener("mousemove", onMove);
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
        <svg
          width="16"
          height="16"
          viewBox="0 0 26 26"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="-mt-[2px] -ml-[2px] drop-shadow-[0_1px_2px_rgba(0,0,0,0.6)]"
        >
          <path
            d="M4.4 3.0C3.3 2.5 2.2 3.6 2.7 4.7L10.1 22.1C10.6 23.3 12.3 23.2 12.7 21.9L14.8 15.6C15.0 15.1 15.4 14.7 15.9 14.5L22.2 12.4C23.5 12.0 23.6 10.3 22.4 9.8L4.4 3.0Z"
            fill="#141417"
            stroke="#FFFFFF"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
        </svg>

        <AnimatePresence>
          {meta.label && (
            <motion.div
              initial={{ opacity: 0, scale: 0.92, x: 12, y: 2 }}
              animate={{ opacity: 1, scale: 1, x: 14, y: 2 }}
              exit={{ opacity: 0, scale: 0.94, x: 12, y: 2 }}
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
