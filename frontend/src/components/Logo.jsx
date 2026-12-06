export function VectisLogo({ size = 32, className = "" }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" className={className}>
      <defs>
        <linearGradient id="vg1" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#9b84ff"/>
          <stop offset="100%" stopColor="#5a2fd4"/>
        </linearGradient>
      </defs>
      <path d="M16 2L4 7v9c0 6.6 5.1 12.8 12 14 6.9-1.2 12-7.4 12-14V7L16 2z"
        fill="url(#vg1)" fillOpacity="0.18" stroke="url(#vg1)" strokeWidth="1.5"/>
      <path d="M10 16l4 4 8-8" stroke="#9b84ff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  );
}
export const PRODUCT_NAME = "Vectis";
export const PRODUCT_TAGLINE = "API Security Platform";
