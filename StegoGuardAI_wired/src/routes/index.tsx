import { createFileRoute } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Upload } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { DetailTabs } from "@/components/stego/DetailTabs";
import { Heatmap } from "@/components/stego/Heatmap";
import { toneBadge, toneText } from "@/components/stego/tone";
import { severityTone } from "@/lib/stego-models";
import { fetchModels, fetchScan, uploadModel } from "@/lib/api";
import { adaptScanResponse } from "@/lib/adapt-report";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "StegoGuard AI — Model Weight Security Audit" },
      {
        name: "description",
        content:
          "Scan AI model weight files for steganographic payloads, hidden malware, and implanted backdoors before deployment.",
      },
      { property: "og:title", content: "StegoGuard AI — Model Weight Security Audit" },
      {
        property: "og:description",
        content:
          "Enterprise pre-deployment auditing for model artifacts: stego risk, backdoor triggers, and layer-level heat mapping.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Dashboard,
});

function Dashboard() {
  const [file, setFile] = useState<string | null>(null);
  const [runId, setRunId] = useState(0);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const queryClient = useQueryClient();

  const modelsQuery = useQuery({ queryKey: ["models"], queryFn: fetchModels });

  // Once the model list loads, default the selector to the first artifact.
  useEffect(() => {
    if (!file && modelsQuery.data && modelsQuery.data.length > 0) {
      setFile(modelsQuery.data[0]!);
    }
  }, [modelsQuery.data, file]);

  const uploadMutation = useMutation({
    mutationFn: uploadModel,
    onSuccess: async (data) => {
      setUploadError(null);
      // Refresh the model list so the newly uploaded artifact appears in
      // the dropdown, then select and scan it immediately.
      await queryClient.invalidateQueries({ queryKey: ["models"] });
      setFile(data.filename);
      setRunId((n) => n + 1);
    },
    onError: (err: Error) => {
      setUploadError(err.message);
    },
  });

  const handleFileSelected = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files?.[0];
    e.target.value = ""; // allow re-selecting the same filename later
    if (!selected) return;
    setUploadError(null);
    uploadMutation.mutate(selected);
  };

  const scanQuery = useQuery({
    queryKey: ["scan", file, runId],
    queryFn: () => fetchScan(file!),
    enabled: !!file,
  });

  if (modelsQuery.isLoading) {
    return <StatusScreen text="Loading model artifacts…" />;
  }
  if (modelsQuery.isError) {
    return (
      <StatusScreen
        text={`Could not reach the scan API. Is api.py running? (${(modelsQuery.error as Error).message})`}
        isError
      />
    );
  }
  if (!file || scanQuery.isLoading) {
    return <StatusScreen text="Running full security audit…" />;
  }
  if (scanQuery.isError) {
    return (
      <StatusScreen
        text={`Scan failed: ${(scanQuery.error as Error).message}`}
        isError
      />
    );
  }

  const report = adaptScanResponse(scanQuery.data!);
  const tone = severityTone(report.severity);
  const models = modelsQuery.data ?? [];

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 border-b border-border bg-background/80 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-[1180px] items-center justify-between px-6">
          <div className="flex items-center gap-3">
            <svg viewBox="0 0 24 24" className="h-6 w-6 text-primary" fill="none" strokeWidth="1.5" stroke="currentColor">
              <path d="M12 3 4.5 6v6c0 4.2 3.1 7.6 7.5 9 4.4-1.4 7.5-4.8 7.5-9V6L12 3Z" strokeLinejoin="round" />
              <path d="M9 12h6M10.5 9.5h3M10.5 14.5h3" strokeLinecap="round" />
            </svg>
            <span className="text-[15px] font-semibold tracking-tight text-foreground">
              StegoGuard AI
            </span>
          </div>
          <span className="flex items-center gap-2 rounded-full border border-safe/25 bg-safe-soft px-3 py-1.5 text-xs font-medium text-safe">
            <span className="h-1.5 w-1.5 rounded-full bg-safe" />
            System Ready
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-[1180px] px-6 py-10">
        <h1 className="max-w-2xl text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">
          Deployment integrity audit for model artifacts
        </h1>
        <p className="mt-3 max-w-xl text-sm text-muted-foreground">
          Detect steganographic payloads, weight anomalies, and implanted backdoors before a model
          reaches production.
        </p>

        <section className="panel mt-8 p-6">
          <label
            htmlFor="artifact"
            className="text-xs font-medium tracking-[0.12em] text-muted-foreground uppercase"
          >
            Select model artifact from supply chain
          </label>
          <div className="mt-3 flex flex-col gap-3 sm:flex-row">
            <Select
              value={file}
              onValueChange={(v) => {
                setFile(v);
                setRunId((n) => n + 1);
              }}
            >
              <SelectTrigger
                id="artifact"
                className="h-11 flex-1 rounded-xl border-border bg-surface-alt font-mono text-sm"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent className="rounded-xl">
                {models.map((m) => (
                  <SelectItem key={m} value={m} className="font-mono text-sm">
                    {m}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              className="h-11 rounded-xl px-6"
              onClick={() => setRunId((n) => n + 1)}
            >
              Run Full Security Audit
            </Button>
          </div>
        </section>

        <section className="panel mt-4 p-6">
          <label className="text-xs font-medium tracking-[0.12em] text-muted-foreground uppercase">
            Add additional model artifact
          </label>
          <p className="mt-1 text-xs text-muted-foreground">
            Upload a new <span className="font-mono">.pth</span> file to add it to the supply
            chain intake list above — it won't replace or remove the existing artifacts.
          </p>
          <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center">
            <input
              ref={fileInputRef}
              type="file"
              accept=".pth"
              onChange={handleFileSelected}
              className="hidden"
            />
            <Button
              variant="outline"
              className="h-11 rounded-xl px-6"
              disabled={uploadMutation.isPending}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload className="mr-2 h-4 w-4" />
              {uploadMutation.isPending ? "Uploading…" : "Upload .pth file"}
            </Button>
            {uploadMutation.isSuccess && !uploadError && (
              <span className="text-xs text-safe">
                Uploaded <span className="font-mono">{uploadMutation.data.filename}</span> —
                scanning now.
              </span>
            )}
            {uploadError && <span className="text-xs text-critical">{uploadError}</span>}
          </div>
        </section>

        <section
          key={runId}
          className="mt-6 grid animate-in fade-in-50 slide-in-from-bottom-1 gap-4 duration-500 sm:grid-cols-2 lg:grid-cols-4"
        >
          <div className="panel p-5">
            <p className="text-xs text-muted-foreground">Target Model</p>
            <p className="mt-3 truncate font-mono text-sm text-foreground" title={report.file}>
              {report.file}
            </p>
            <p className="num mt-1 text-[11px] text-muted-foreground">
              sha256:{report.sha256.slice(0, 10)}…
            </p>
          </div>

          <Metric label="Steganography Risk" value={report.stego} />
          <Metric label="Backdoor / Trigger Risk" value={report.backdoor} />

          <div className="panel p-5 shadow-lift">
            <p className="text-xs text-muted-foreground">Combined Severity</p>
            <div
              className={`num mt-3 inline-flex items-baseline gap-2 rounded-xl border px-3 py-2 ${toneBadge[tone]}`}
            >
              <span className="text-2xl font-semibold">{report.combined.toFixed(1)}%</span>
              <span className="text-xs font-semibold tracking-wider">{report.severity}</span>
            </div>
            <p className="mt-3 text-xs text-muted-foreground">
              {report.severity === "NONE"
                ? "Artifact cleared for deployment."
                : "Deployment blocked pending review."}
            </p>
          </div>
        </section>

        <section className="panel mt-6 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-base font-semibold tracking-tight text-foreground">
              Layer Risk Profile (Heat Map)
            </h2>
            <span className="num text-xs text-muted-foreground">
              {report.blocks.length} blocks ·{" "}
              {new Set(report.blocks.map((b) => b.layer)).size} layers
            </span>
          </div>
          <div className="mt-6">
            <Heatmap blocks={report.blocks} />
          </div>
        </section>

        <section className="mt-6">
          <DetailTabs key={report.file} report={report} />
        </section>

        <footer className="mt-10 border-t border-border pt-6 text-xs text-muted-foreground">
          StegoGuard AI · Scan engine v2.4 · Results reflect the selected artifact only.
        </footer>
      </main>
    </div>
  );
}

function StatusScreen({ text, isError = false }: { text: string; isError?: boolean }) {
  return (
    <div className="flex min-h-screen items-center justify-center px-6">
      <div className={`panel max-w-md p-6 text-center text-sm ${isError ? "text-critical" : "text-muted-foreground"}`}>
        {text}
      </div>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: number }) {
  const tone = value >= 75 ? "critical" : value >= 45 ? "high" : value >= 18 ? "warn" : "safe";
  return (
    <div className="panel p-5">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`num mt-3 text-2xl font-semibold ${toneText[tone]}`}>{value.toFixed(1)}%</p>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-muted">
        <div
          className={`h-full rounded-full transition-all duration-700 ease-out ${
            tone === "safe"
              ? "bg-safe"
              : tone === "warn"
                ? "bg-warn"
                : tone === "high"
                  ? "bg-high"
                  : "bg-critical"
          }`}
          style={{ width: `${Math.max(value, 2)}%` }}
        />
      </div>
    </div>
  );
}
