import type { SVGProps } from "react";

interface PreflightLogoProps extends SVGProps<SVGSVGElement> {
  size?: number;
  withWordmark?: boolean;
  wordmarkClassName?: string;
}

/**
 * Official preFlight aerodynamic 3-wing check emblem traced directly from the brand mark.
 */
export function PreflightLogo({
  size = 26,
  withWordmark = false,
  wordmarkClassName = "text-[17px] font-semibold tracking-[-0.03em] text-white",
  className = "",
  ...props
}: PreflightLogoProps) {
  const mark = (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={`shrink-0 ${className}`}
      aria-hidden="true"
      {...props}
    >
      <path
        d="M44.7 97.2L38.1 96.9L32.3 93.5L5.3 66.6L5.1 65.5L10.0 62.5L13.2 61.6L18.2 61.5L21.8 62.5L26.3 65.0L38.2 77.0L39.9 78.1L43.0 78.5L45.6 77.4L68.2 54.8L79.0 44.0L82.0 39.6L84.7 32.2L85.5 24.7L91.5 30.6L94.4 36.9L94.9 45.6L92.1 52.9L51.2 94.5Z"
        fill="currentColor"
      />
      <path
        d="M42.9 69.1L41.5 69.1L31.3 58.5L44.0 45.4L45.2 42.4L44.6 40.1L19.9 14.2L20.3 11.6L21.9 10.0L25.6 9.1L28.8 9.4L31.6 9.1L35.7 10.0L40.1 12.4L64.7 37.1L66.3 40.1L66.3 44.2L64.7 47.2Z"
        fill="currentColor"
      />
      <path
        d="M75.6 39.6L74.7 39.6L72.1 33.4L45.9 7.1L45.7 6.0L46.5 5.1L50.5 3.5L53.7 2.5L58.8 2.5L62.4 3.5L68.2 6.9L76.7 15.9L79.7 23.6L79.7 30.0L78.3 35.0Z"
        fill="currentColor"
      />
    </svg>
  );

  if (!withWordmark) {
    return <span className="inline-flex items-center text-white">{mark}</span>;
  }

  return (
    <span className="inline-flex items-center gap-2.5 text-white select-none">
      {mark}
      <span className={wordmarkClassName}>preFlight</span>
    </span>
  );
}
