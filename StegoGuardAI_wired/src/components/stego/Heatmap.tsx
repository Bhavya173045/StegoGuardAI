import { useState } from "react";
import { riskTone, type Block } from "@/lib/stego-models";
import { toneBlock } from "./tone";

export function Heatmap({ blocks }: { blocks: Block[] }) {
  const [active, setActive] = useState<Block | null>(null);

  // Group by the layer name actually present in the data, in first-seen
  // order -- so this renders correctly for any model (2 layers, 5 layers,
  // 40+ transformer layers) instead of assuming a fixed fake layout.
  const groups: { name: string; slice: Block[] }[] = [];
  for (const b of blocks) {
    const existing = groups.find((g) => g.name === b.layer);
    if (existing) existing.slice.push(b);
    else groups.push({ name: b.layer, slice: [b] });
  }

  return (
    <div>
      <div className="flex items-end gap-3">
        {groups.map((g) => (
          <div key={g.name} style={{ flexGrow: g.slice.length }} className="min-w-0">
            <div className="flex gap-[3px]">
              {g.slice.map((b) => {
                const tone = riskTone(b.risk);
                return (
                  <button
                    key={b.id}
                    type="button"
                    aria-label={`${b.layer} block ${b.id}`}
                    onMouseEnter={() => setActive(b)}
                    onFocus={() => setActive(b)}
                    onMouseLeave={() => setActive(null)}
                    onBlur={() => setActive(null)}
                    className={`h-16 flex-1 rounded-[4px] transition-all duration-500 ease-out outline-none hover:scale-y-110 focus-visible:ring-2 focus-visible:ring-ring ${toneBlock[tone]}`}
                    style={{ opacity: 0.78 + Math.min(0.22, b.risk / 450) }}
                  />
                );
              })}
            </div>
            <div className="mt-2 truncate font-mono text-[11px] text-muted-foreground">{g.name}</div>
          </div>
        ))}
      </div>

      <div className="mt-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4 text-xs text-muted-foreground">
          <LegendDot className="bg-safe" label="Normal Range" />
          <span aria-hidden>·</span>
          <LegendDot className="bg-warn" label="Elevated" />
          <span aria-hidden>·</span>
          <LegendDot className="bg-critical" label="Critical Payload Spike" />
        </div>

        <div
          className="min-h-9 rounded-md border border-border bg-surface-alt px-3 py-1.5 font-mono text-[11px] text-foreground transition-opacity duration-200"
          style={{ opacity: active ? 1 : 0.45 }}
        >
          {active ? (
            <span className="flex flex-wrap gap-x-4 gap-y-1">
              <span>{active.layer}</span>
              <span>risk {active.risk.toFixed(1)}%</span>
            </span>
          ) : (
            <span className="text-muted-foreground">Hover a block for layer metadata</span>
          )}
        </div>
      </div>
    </div>
  );
}

function LegendDot({ className, label }: { className: string; label: string }) {
  return (
    <span className="flex items-center gap-2">
      <span className={`h-2.5 w-2.5 rounded-[2px] ${className}`} />
      {label}
    </span>
  );
}
