/** DOMVault brand mark: a browser-window frame interlocking with a shield/vault prism. */
export function LogoMark({ size = 28, className = "" }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="DOMVault logo"
      role="img"
    >
      <rect x="0.5" y="0.5" width="31" height="31" rx="7.5" fill="#111318" stroke="rgba(255,255,255,0.10)" />
      {/* browser window frame */}
      <rect x="5.25" y="6.25" width="17.5" height="14.5" rx="2.5" stroke="#E6E8EC" strokeWidth="1.6" />
      <path d="M5.25 10.25H22.75" stroke="#E6E8EC" strokeWidth="1.4" />
      <circle cx="8" cy="8.25" r="0.85" fill="#E6E8EC" />
      <circle cx="10.6" cy="8.25" r="0.85" fill="#E6E8EC" />
      {/* shield / vault prism interlocking the frame */}
      <path
        d="M21.25 12.25L27 14.35V19.1C27 22.45 24.65 25.05 21.25 26.25C17.85 25.05 15.5 22.45 15.5 19.1V14.35L21.25 12.25Z"
        fill="#111318"
        stroke="#10B981"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path d="M21.25 15.6L23.6 19.2L21.25 22.8L18.9 19.2L21.25 15.6Z" stroke="#10B981" strokeWidth="1.3" strokeLinejoin="round" />
      <path d="M21.25 18.2V20.2" stroke="#10B981" strokeWidth="1.3" strokeLinecap="round" />
    </svg>
  );
}
