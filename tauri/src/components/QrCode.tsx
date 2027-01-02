import { useMemo } from "react";

/**
 * 纯 TypeScript 实现的 ISO/IEC 18004 二维码（Byte 模式、ECC Level L、版本 1–10），
 * 用于局域网无线投屏扫码配对，零外部运行时依赖并在亮/暗主题下保持高对比度白底静区。
 */

type VersionSpec = {
  size: number;
  dataCodewords: number;
  ecPerBlock: number;
  g1Blocks: number;
  g1Data: number;
  g2Blocks: number;
  g2Data: number;
  align: readonly number[];
};

const VERSIONS: readonly VersionSpec[] = [
  { size: 21, dataCodewords: 19, ecPerBlock: 7, g1Blocks: 1, g1Data: 19, g2Blocks: 0, g2Data: 0, align: [] },
  { size: 25, dataCodewords: 34, ecPerBlock: 10, g1Blocks: 1, g1Data: 34, g2Blocks: 0, g2Data: 0, align: [6, 18] },
  { size: 29, dataCodewords: 55, ecPerBlock: 15, g1Blocks: 1, g1Data: 55, g2Blocks: 0, g2Data: 0, align: [6, 22] },
  { size: 33, dataCodewords: 80, ecPerBlock: 20, g1Blocks: 1, g1Data: 80, g2Blocks: 0, g2Data: 0, align: [6, 26] },
  { size: 37, dataCodewords: 108, ecPerBlock: 26, g1Blocks: 1, g1Data: 108, g2Blocks: 0, g2Data: 0, align: [6, 30] },
  { size: 41, dataCodewords: 136, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 0, g2Data: 0, align: [6, 34] },
  { size: 45, dataCodewords: 156, ecPerBlock: 20, g1Blocks: 2, g1Data: 78, g2Blocks: 0, g2Data: 0, align: [6, 22, 38] },
  { size: 49, dataCodewords: 194, ecPerBlock: 24, g1Blocks: 2, g1Data: 97, g2Blocks: 0, g2Data: 0, align: [6, 24, 42] },
  { size: 53, dataCodewords: 232, ecPerBlock: 30, g1Blocks: 2, g1Data: 116, g2Blocks: 0, g2Data: 0, align: [6, 26, 46] },
  { size: 57, dataCodewords: 274, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 2, g2Data: 69, align: [6, 28, 50] },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGenerator(ecCount);
  const work = new Uint8Array(data.length + ecCount);
  work.set(data);
  for (let i = 0; i < data.length; i++) {
    const coef = work[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j++) {
        work[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return work.slice(data.length);
}

/**
 * 导出 15-bit ISO/IEC 18004 格式信息字（ECC Level L = 01，MSB 为 bit 14），供编码与自动化校验复用。
 */
export function formatBits(mask: number): number {
  const data = (1 << 3) | mask; // ECC L = 01
  let rem = data << 10;
  for (let bit = 14; bit >= 10; bit--) {
    if ((rem >> bit) & 1) rem ^= 0x537 << (bit - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version: number): number {
  let rem = version << 12;
  for (let bit = 17; bit >= 12; bit--) {
    if ((rem >> bit) & 1) rem ^= 0x1f25 << (bit - 12);
  }
  return (version << 12) | rem;
}

/**
 * 编码生成 ISO/IEC 18004 二维码布尔矩阵（Byte 模式、ECC Level L、版本 1–10），供组件渲染与离线解码测试使用。
 */
export function encodeQrMatrix(text: string): boolean[][] | null {
  const bytes = new TextEncoder().encode(text);
  let versionIndex = -1;
  for (let i = 0; i < VERSIONS.length; i++) {
    const countBits = i + 1 >= 10 ? 16 : 8;
    const totalBitsNeeded = 4 + countBits + bytes.length * 8;
    if (totalBitsNeeded <= VERSIONS[i].dataCodewords * 8) {
      versionIndex = i;
      break;
    }
  }
  if (versionIndex < 0) return null;

  const version = versionIndex + 1;
  const spec = VERSIONS[versionIndex];
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version >= 10 ? 16 : 8);
  for (const byte of bytes) pushBits(byte, 8);
  const maxDataBits = spec.dataCodewords * 8;
  pushBits(0, Math.min(4, maxDataBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  let padByte = 0xec;
  while (bits.length < maxDataBits) {
    pushBits(padByte, 8);
    padByte = padByte === 0xec ? 0x11 : 0xec;
  }

  const dataBytes = new Uint8Array(spec.dataCodewords);
  for (let i = 0; i < spec.dataCodewords; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    dataBytes[i] = v;
  }

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < spec.g1Blocks; i++) {
    const block = dataBytes.slice(offset, offset + spec.g1Data);
    offset += spec.g1Data;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.g2Blocks; i++) {
    const block = dataBytes.slice(offset, offset + spec.g2Data);
    offset += spec.g2Data;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }

  const stream: number[] = [];
  const maxBlockLen = Math.max(spec.g1Data, spec.g2Data);
  for (let col = 0; col < maxBlockLen; col++) {
    for (const block of dataBlocks) if (col < block.length) stream.push(block[col]);
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (const block of ecBlocks) stream.push(block[col]);
  }

  const n = spec.size;
  const modules: boolean[][] = Array.from({ length: n }, () => Array(n).fill(false));
  const reserved: boolean[][] = Array.from({ length: n }, () => Array(n).fill(false));
  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < n && c >= 0 && c < n) {
      modules[r][c] = dark;
      reserved[r][c] = true;
    }
  };
  const drawFinder = (top: number, left: number) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const dark =
          r >= 0 && r <= 6 && c >= 0 && c <= 6 &&
          (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setFunc(top + r, left + c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  for (let i = 8; i < n - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }
  setFunc(n - 8, 8, true);

  // 仅跳过与三个定位符重叠的角落对齐符，不能跳过落在地平/垂直时序线 (6, c) / (r, 6) 上的有效对齐符（如版本 7+），
  // 否则会导致版本 7 及以上所有数据位发生偏移。
  for (const r of spec.align) {
    for (const c of spec.align) {
      const overlapsFinder =
        (r <= 8 && c <= 8) || (r <= 8 && c >= n - 8) || (r >= n - 8 && c <= 8);
      if (overlapsFinder) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }

  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      reserved[8][i] = true;
      reserved[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i++) {
    reserved[8][n - 1 - i] = true;
    if (i < 7) reserved[n - 1 - i][8] = true;
  }

  if (version >= 7) {
    const vBits = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = n - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  let bitIdx = 0;
  let upward = true;
  for (let col = n - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5;
    for (let step = 0; step < n; step++) {
      const row = upward ? n - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (!reserved[row][c]) {
          const byteIdx = bitIdx >> 3;
          const dark = byteIdx < stream.length ? ((stream[byteIdx] >> (7 - (bitIdx & 7))) & 1) === 1 : false;
          modules[row][c] = dark;
          bitIdx++;
        }
      }
    }
    upward = !upward;
  }

  // 严格按照 ISO/IEC 18004 Figure 25 写入两份 15-bit 格式信息（bit 14 为 MSB，bit 0 为 LSB），
  // 并保留 (n - 8, 8) 处的固定暗模块不被覆盖；先前实现将比特序反转并误写固定暗模块，导致手机相机无法识别。
  const applyFormat = (grid: boolean[][], mask: number) => {
    const fmt = formatBits(mask);
    for (let bit = 0; bit < 15; bit++) {
      const dark = ((fmt >> bit) & 1) === 1;
      // 副本 1：左上定位符外围（纵向 0..5, 7, 8 对应 bit 0..7；横向 7, 5..0 对应 bit 8..14）
      if (bit < 6) grid[bit][8] = dark;
      else if (bit === 6) grid[7][8] = dark;
      else if (bit === 7) grid[8][8] = dark;
      else if (bit === 8) grid[8][7] = dark;
      else grid[8][14 - bit] = dark;

      // 副本 2：右上横向 n-1..n-8 对应 bit 0..7；左下纵向 n-7..n-1 对应 bit 8..14
      if (bit < 8) grid[8][n - 1 - bit] = dark;
      else grid[n - 15 + bit][8] = dark;
    }
  };

  let bestGrid = modules;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = modules.map((row, r) =>
      row.map((val, c) => {
        if (reserved[r][c]) return val;
        const flip =
          mask === 0 ? (r + c) % 2 === 0 :
          mask === 1 ? r % 2 === 0 :
          mask === 2 ? c % 3 === 0 :
          mask === 3 ? (r + c) % 3 === 0 :
          mask === 4 ? (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0 :
          mask === 5 ? ((r * c) % 2) + ((r * c) % 3) === 0 :
          mask === 6 ? (((r * c) % 2) + ((r * c) % 3)) % 2 === 0 :
          (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
        return flip ? !val : val;
      }),
    );
    applyFormat(candidate, mask);
    let score = 0;
    for (let r = 0; r < n; r++) {
      let run = 1;
      for (let c = 1; c < n; c++) {
        if (candidate[r][c] === candidate[r][c - 1]) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (let c = 0; c < n; c++) {
      let run = 1;
      for (let r = 1; r < n; r++) {
        if (candidate[r][c] === candidate[r - 1][c]) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    if (score < bestScore) {
      bestScore = score;
      bestGrid = candidate;
    }
  }
  return bestGrid;
}

export function QrCode({
  value,
  size = 136,
  label,
  className = "",
}: {
  value: string;
  size?: number;
  label: string;
  className?: string;
}) {
  const matrix = useMemo(() => (value ? encodeQrMatrix(value) : null), [value]);
  if (!matrix) return null;
  // ISO/IEC 18004 规定四周至少保留 4 个模块的白底静区（此前 quiet=2 过窄，屏幕反光或裁剪时易拒识），
  // 前景色使用纯黑 #000000 保证移动设备摄像头在各种屏幕亮度下的识别对比度。
  const quiet = 4;
  const dim = matrix.length + quiet * 2;
  const parts: string[] = [];
  for (let r = 0; r < matrix.length; r++) {
    for (let c = 0; c < matrix[r].length; c++) {
      if (matrix[r][c]) parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
    }
  }
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox={`0 0 ${dim} ${dim}`}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect width={dim} height={dim} fill="#ffffff" />
      <path d={parts.join("")} fill="#000000" />
    </svg>
  );
}
