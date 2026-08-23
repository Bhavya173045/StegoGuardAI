import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { riskTone, severityTone, type Finding, type ModelReport } from "@/lib/stego-models";
import { toneBadge, toneRail, toneText } from "./tone";

function FindingRow({ f }: { f: Finding }) {
  const tone = riskTone(f.risk);
  return (
    <li className="flex items-start gap-4 rounded-xl border border-border bg-surface-alt/60 p-4">
      <span className={`mt-1 h-10 w-[3px] shrink-0 rounded-full ${toneRail[tone]}`} />
      <div className="min-w-0 flex-1">
        <p className="font-mono text-sm text-foreground">{f.layer}</p>
        <p className="mt-1 text-sm text-muted-foreground">{f.reason}</p>
      </div>
      <span className={`num shrink-0 text-sm font-medium ${toneText[tone]}`}>{f.risk.toFixed(1)}%</span>
    </li>
  );
}

function CleanState({ text }: { text: string }) {
  return (
    <div className="flex items-center gap-3 rounded-xl border border-safe/25 bg-safe-soft p-4">
      <svg viewBox="0 0 24 24" className="h-5 w-5 text-safe" fill="none" stroke="currentColor" strokeWidth="1.6">
        <path d="m4.5 12.5 4.5 4.5 10.5-10.5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <p className="text-sm font-medium text-safe">{text}</p>
    </div>
  );
}

function SubHead({ children }: { children: string }) {
  return (
    <h3 className="mb-3 text-xs font-semibold tracking-[0.12em] text-muted-foreground uppercase">
      {children}
    </h3>
  );
}

export function DetailTabs({ report }: { report: ModelReport }) {
  const tone = severityTone(report.severity);

  const download = () => {
    const payload = {
      artifact: report.file,
      sha256: report.sha256,
      scanned_at: report.scanned,
      scores: { stego: report.stego, backdoor: report.backdoor, combined: report.combined },
      severity: report.severity,
      contributing_signals: report.signals,
      flagged_layers: report.anomalies,
      recovered_payloads: report.payloads,
    };
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = `${report.file.replace(/\.pth$/, "")}_stegoguard_report.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Tabs defaultValue="stego" className="panel p-2 sm:p-3">
      <TabsList className="h-auto w-full flex-wrap justify-start gap-1 rounded-xl bg-surface-alt p-1">
        {(
          [
            { v: "stego", label: "Stego & Weight Anomalies" },
            { v: "backdoor", label: "Backdoor & Cross-Layer" },
            { v: "payloads", label: "Exfiltrated Payloads" },
            { v: "cert", label: "Audit Certificate" },
          ] as const
        ).map(({ v, label }) => (
          <TabsTrigger
            key={v}
            value={v}
            className="rounded-lg px-4 py-2 text-sm data-[state=active]:bg-card data-[state=active]:text-primary data-[state=active]:shadow-none"
          >
            {label}
          </TabsTrigger>
        ))}
      </TabsList>

      <div className="p-4 sm:p-6">
        <TabsContent value="stego" className="mt-0 animate-in fade-in-50 duration-300">
          {report.anomalies.length === 0 ? (
            <CleanState text="No anomalies detected across 40 sampled weight blocks." />
          ) : (
            <ul className="space-y-3">
              {report.anomalies.map((f) => (
                <FindingRow key={f.layer} f={f} />
              ))}
            </ul>
          )}
        </TabsContent>

        <TabsContent value="backdoor" className="mt-0 animate-in fade-in-50 duration-300">
          <div className="grid gap-6 lg:grid-cols-2">
            <section>
              <SubHead>Per-Layer Saturation & Outliers</SubHead>
              {report.saturation.length === 0 ? (
                <CleanState text="No saturation outliers detected." />
              ) : (
                <ul className="space-y-3">
                  {report.saturation.map((f) => (
                    <FindingRow key={f.layer} f={f} />
                  ))}
                </ul>
              )}
            </section>
            <section>
              <SubHead>Cross-Layer Statistical Anomalies</SubHead>
              {report.crossLayer.length === 0 ? (
                <CleanState text="Distributions consistent with network baseline." />
              ) : (
                <ul className="space-y-3">
                  {report.crossLayer.map((f) => (
                    <FindingRow key={f.layer} f={f} />
                  ))}
                </ul>
              )}
            </section>
          </div>
        </TabsContent>

        <TabsContent value="payloads" className="mt-0 animate-in fade-in-50 duration-300">
          {report.payloads.length === 0 ? (
            <CleanState text="No readable payloads recovered." />
          ) : (
            <div className="overflow-hidden rounded-xl border border-border bg-surface-alt">
              <div className="flex items-center justify-between border-b border-border px-4 py-2.5">
                <span className="font-mono text-[11px] text-muted-foreground">
                  recovered_strings — LSB extraction
                </span>
                <span className={`num rounded border px-2 py-0.5 text-[11px] ${toneBadge.critical}`}>
                  {report.payloads.length} string{report.payloads.length > 1 ? "s" : ""}
                </span>
              </div>
              <pre className="overflow-x-auto px-4 py-4 font-mono text-[13px] leading-7 text-foreground">
                {report.payloads.map((p, i) => (
                  <div key={p}>
                    <span className="mr-4 text-muted-foreground select-none">
                      {String(i + 1).padStart(2, "0")}
                    </span>
                    {p}
                  </div>
                ))}
              </pre>
            </div>
          )}
        </TabsContent>

        <TabsContent value="cert" className="mt-0 animate-in fade-in-50 duration-300">
          <div className="rounded-xl border border-border bg-surface-alt/60 p-6">
            <div className="flex flex-wrap items-start justify-between gap-6">
              <div>
                <p className="text-xs tracking-[0.12em] text-muted-foreground uppercase">
                  Audit certificate
                </p>
                <p className="mt-2 font-mono text-lg text-foreground">{report.file}</p>
                <p className="num mt-1 text-xs text-muted-foreground">
                  sha256:{report.sha256.slice(0, 12)}…{report.sha256.slice(-8)}
                </p>
              </div>
              <span
                className={`num rounded-lg border px-4 py-2 text-sm font-semibold ${toneBadge[tone]}`}
              >
                {report.severity} · {report.combined.toFixed(1)}%
              </span>
            </div>

            <dl className="mt-6 grid gap-5 border-t border-border pt-6 sm:grid-cols-3">
              <div>
                <dt className="text-xs text-muted-foreground">Combined risk score</dt>
                <dd className="num mt-1 text-sm text-foreground">{report.combined.toFixed(1)}%</dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">Scan completed</dt>
                <dd className="num mt-1 text-sm text-foreground">{report.scanned}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">Verdict</dt>
                <dd className={`mt-1 text-sm font-medium ${toneText[tone]}`}>
                  {report.severity === "NONE" ? "Cleared for deployment" : "Deployment blocked"}
                </dd>
              </div>
            </dl>

            <div className="mt-6 border-t border-border pt-6">
              <SubHead>Contributing signals</SubHead>
              <ul className="flex flex-wrap gap-2">
                {report.signals.map((s) => (
                  <li
                    key={s}
                    className="rounded-md border border-border bg-card px-3 py-1.5 text-xs text-muted-foreground"
                  >
                    {s}
                  </li>
                ))}
              </ul>
            </div>

            <Button onClick={download} className="mt-6">
              Download JSON Report
            </Button>
          </div>
        </TabsContent>
      </div>
    </Tabs>
  );
}
