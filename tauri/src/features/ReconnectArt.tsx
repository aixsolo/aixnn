import { useId } from "react";

export function ReconnectArt() {
  const id = useId();
  return <svg className="reconnect-art" viewBox="0 0 400 132" aria-hidden="true">
    <defs>
      <linearGradient id={id}>
        <stop stopColor="var(--safe)" stopOpacity="0" />
        <stop offset=".27" stopColor="var(--safe)" />
        <stop offset=".72" stopColor="var(--signal)" />
        <stop offset="1" stopColor="var(--signal)" stopOpacity="0" />
      </linearGradient>
      <radialGradient id={id + "halo"}>
        <stop stopColor="var(--signal)" stopOpacity=".6" />
        <stop offset="1" stopColor="var(--signal)" stopOpacity="0" />
      </radialGradient>
    </defs>
    <g fill="none" stroke={`url(#${id})`}>
      {Array.from({ length: 22 }, (_, i) =>
        <path key={i} opacity={0.23 + i * 0.023}
          d={`M0 76 C95 ${105 - i * 5} 109 ${-64 + i * 7} 200 66 S325 ${76 - i * 5} 400 56`} />)}
      <ellipse cx="200" cy="66" rx="118" ry="36" transform="rotate(-18 200 66)" opacity=".6" />
      <circle cx="200" cy="66" r="61" opacity=".22" strokeDasharray="2 5" />
    </g>
    {[ [98, 75], [200, 66], [302, 57] ].map(([x, y], i) =>
      <g key={x} transform={`translate(${x} ${y})`}>
        <circle r={i === 1 ? 30 : 16} fill={`url(#${id}halo)`} />
        <circle r={i === 1 ? 6 : 3} fill="var(--ink)" />
      </g>)}
  </svg>;
}
