import type { SVGProps } from "react";

interface PreflightLogoProps extends SVGProps<SVGSVGElement> {
  size?: number;
}

/**
 * Custom geometric Preflight emblem: code brackets framing a launch delta vector + live telemetry node.
 */
export function PreflightLogo({ size = 28, className = "", ...props }: PreflightLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
      {...props}
    >
      <rect
        x="1.5"
        y="1.5"
        width="29"
        height="29"
        rx="8"
        fill="#0f0d1a"
        stroke="rgba(255,255,255,0.16)"
        strokeWidth="1.25"
      />
      {/* Left & right code/runway brackets */}
      <path
        d="M9.5 11.2L6.2 16L9.5 20.8"
        stroke="#a1a1aa"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M22.5 11.2L25.8 16L22.5 20.8"
        stroke="#a1a1aa"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Ascending preflight delta / check trajectory */}
      <path
        d="M12.2 19.6L16 10.6L19.8 19.6L16 17.5L12.2 19.6Z"
        fill="#f4f4f5"
      />
      {/* Live telemetry dot */}
      <circle cx="23.5" cy="8.5" r="2.1" fill="#10b981" />
    </svg>
  );
}
