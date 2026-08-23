export type Tone = "safe" | "warn" | "high" | "critical";

export const toneBlock: Record<Tone, string> = {
  safe: "bg-safe",
  warn: "bg-warn",
  high: "bg-high",
  critical: "bg-critical",
};

export const toneBadge: Record<Tone, string> = {
  safe: "bg-safe-soft text-safe border-safe/25",
  warn: "bg-warn-soft text-warn border-warn/30",
  high: "bg-high-soft text-high border-high/30",
  critical: "bg-critical-soft text-critical border-critical/25",
};

export const toneText: Record<Tone, string> = {
  safe: "text-safe",
  warn: "text-warn",
  high: "text-high",
  critical: "text-critical",
};

export const toneRail: Record<Tone, string> = {
  safe: "bg-safe/60",
  warn: "bg-warn/70",
  high: "bg-high/70",
  critical: "bg-critical/70",
};
