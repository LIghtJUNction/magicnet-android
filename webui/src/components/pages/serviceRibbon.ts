// Sample the two edges of the gap on the same surface as the main ribbon.
// Three half turns exchange the ends: point(2π, u) = point(0, -u).
const turn = 2 * Math.PI;
const gap = turn / 13;
const halfWidth = 11; // Eleven on either side of the central strand.

function trace(u: number, from: number, to: number, steps: number): string {
  const points = [];
  for (let i = 0; i <= steps; i++) {
    const t = from + (to - from) * i / steps;
    const twist = 1.5 * t + .4;
    const radius = 96 + 7 * Math.sin(3 * t) + 34 * u * Math.cos(twist)
      + 8 * (1 - u * u) * Math.sin(2 * twist);
    const theta = t + .21 * u * Math.sin(twist);
    const x = radius * Math.sin(theta);
    const y = -radius * Math.cos(theta);
    points.push(x.toFixed(1) + "," + y.toFixed(1));
  }
  return "M" + points.join(" ");
}

// Shared by all renders. Only the short, normalized ends change on confirmation.
const threads = Array.from({ length: 2 * halfWidth + 1 }, (_, i) => (i - halfWidth) / halfWidth);
export const ribbonBody = threads.map(u => trace(u, gap, turn - gap, 144)).join("");
export const ribbonEnds = threads.map((u, i) => ({
  order: Math.abs(i - halfWidth),
  reverse: halfWidth - Math.abs(i - halfWidth),
  right: trace(u, gap, 0, 16),
  left: trace(-u, turn - gap, turn, 16),
}));
export const ribbonCenter = trace(0, gap, turn - gap, 144);
