import { useState, useEffect, useRef, useId } from "react";
import {
  BrainCircuit,
  Network,
  Globe,
  History,
  ShieldAlert,
  Wrench,
  RotateCcw,
  Play,
  StopCircle,
  Download,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Clock,
  ChevronDown,
  ChevronUp,
  Terminal,
  Info,
  ShieldCheck,
} from "lucide-react";
import StatCard from "../components/StatCard";
import SeverityBadge from "../components/SeverityBadge";
import api from "../lib/api";

const ALL_SEVEN_TOOLS = [
  { key: "garak", label: "Garak", group: "AI Security", desc: "LLM prompt injection, jailbreak & disclosure probing" },
  { key: "pyrit", label: "PyRIT", group: "AI Security", desc: "Multi-turn adversarial red-teaming orchestration" },
  { key: "promptfoo", label: "Promptfoo", group: "AI Security", desc: "Prompt, Agent & RAG regression evaluation suites" },
  { key: "giskard", label: "Giskard", group: "AI Security", desc: "Hallucination, leakage & model slice reliability" },
  { key: "art", label: "IBM ART", group: "AI Security", desc: "ML evasion & poisoning robustness for NIDS models" },
  { key: "nmap", label: "Nmap", group: "Network Recon", desc: "XML port/service discovery & firewall visibility" },
  { key: "dig", label: "dig", group: "DNS Intelligence", desc: "A..DNSKEY, DNSSEC validation & delegation trace" },
];

const DASHBOARD_SECTIONS = [
  { id: "ai-security", label: "1. AI Security Assessment", icon: BrainCircuit },
  { id: "network-recon", label: "2. Network Reconnaissance", icon: Network },
  { id: "dns-intel", label: "3. DNS Intelligence", icon: Globe },
  { id: "history", label: "4. Assessment History", icon: History },
  { id: "findings", label: "5. Findings & Evidence", icon: ShieldAlert },
  { id: "remediation", label: "6. Remediation Recommendations", icon: Wrench },
  { id: "retesting", label: "7. Retesting Results", icon: RotateCcw },
];

const TARGET_TYPES = [
  { value: "ml_classifier", label: "Trained ML / NIDS Classifier (IBM ART, Giskard)" },
  { value: "network_host", label: "Network Host / IP (Nmap, dig)" },
  { value: "domain", label: "Domain / DNS Zone (Nmap, dig)" },
  { value: "llm_endpoint", label: "LLM Inference Endpoint (Garak, PyRIT, Promptfoo, Giskard)" },
  { value: "rag_pipeline", label: "RAG / Agent Pipeline (PyRIT, Promptfoo, Giskard)" },
  { value: "web_application", label: "Web Application (Nmap, dig, Promptfoo)" },
];

function mapSeverityBadgeLevel(sev) {
  const s = String(sev || "low").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  return "low";
}

function formatIso(ts) {
  if (!ts) return "—";
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return String(ts);
  }
}

export default function SecurityAssessmentHub() {
  const uid = useId();
  const tabRefs = useRef({});

  // Tool catalog & availability state
  const [toolsCatalog, setToolsCatalog] = useState({});
  const [targetMatrix, setTargetMatrix] = useState({});
  const [builtinModels, setBuiltinModels] = useState({});

  // Assessment configuration form state
  const [targetType, setTargetType] = useState("ml_classifier");
  const [targetInput, setTargetInput] = useState("nids-logreg-v1");
  const [scopeInput, setScopeInput] = useState("nids-logreg-v1, nids-rf-v1");
  const [authorized, setAuthorized] = useState(false);
  const [allowPrivateScope, setAllowPrivateScope] = useState(false);
  const [authorizeZoneTransfer, setAuthorizeZoneTransfer] = useState(false);
  const [enableOsDetection, setEnableOsDetection] = useState(false);
  const [includeNetworkRecon, setIncludeNetworkRecon] = useState(false);
  const [selectedTools, setSelectedTools] = useState(["art"]);
  const [nmapPorts, setNmapPorts] = useState("80,443,8000,5173");
  const [artEpsilon, setArtEpsilon] = useState("0.20");
  const [artPoisonRate, setArtPoisonRate] = useState("0.15");

  // Active assessment & history state
  const [activeSection, setActiveSection] = useState("ai-security");
  const [currentAssessment, setCurrentAssessment] = useState(null);
  const [historyList, setHistoryList] = useState([]);
  const [isLaunching, setIsLaunching] = useState(false);
  const [errorBanner, setErrorBanner] = useState("");
  const [expandedFindingId, setExpandedFindingId] = useState(null);
  const [retestingId, setRetestingId] = useState(null);

  // 6-dimensional finding filters (target, tool, severity, confidence, date, validation_status)
  const [filterTarget, setFilterTarget] = useState("");
  const [filterTool, setFilterTool] = useState("");
  const [filterSeverity, setFilterSeverity] = useState("");
  const [filterConfidence, setFilterConfidence] = useState("");
  const [filterDate, setFilterDate] = useState("");
  const [filterValidation, setFilterValidation] = useState("");

  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      try {
        const [statusRes, histRes] = await Promise.all([
          api.get("/assessments/tools/status"),
          api.get("/assessments/?limit=30"),
        ]);
        if (cancelled) return;
        setToolsCatalog(statusRes.data?.tools || {});
        setTargetMatrix(statusRes.data?.target_type_matrix || {});
        setBuiltinModels(statusRes.data?.builtin_ml_classifiers || {});
        const list = histRes.data || [];
        setHistoryList(list);
        if (list.length > 0) {
          const detail = await api.get(`/assessments/${list[0].assessment_id}`);
          if (!cancelled) setCurrentAssessment(detail.data);
        }
      } catch (err) {
        if (!cancelled) setErrorBanner(err.message || "Failed to load assessment toolchain status.");
      }
    }
    bootstrap();
    return () => {
      cancelled = true;
    };
  }, []);

  // Poll while currentAssessment is running
  const activeAssessmentId = currentAssessment?.assessment_id;
  const activeAssessmentStatus = currentAssessment?.status;
  useEffect(() => {
    if (!activeAssessmentId || !["running", "queued"].includes(activeAssessmentStatus)) {
      return undefined;
    }
    const timer = setInterval(async () => {
      try {
        const res = await api.get(`/assessments/${activeAssessmentId}`);
        setCurrentAssessment(res.data);
        if (!["running", "queued"].includes(res.data.status)) {
          const histRes = await api.get("/assessments/?limit=30");
          setHistoryList(histRes.data || []);
        }
      } catch {
        // transient poll error ignored
      }
    }, 2000);
    return () => clearInterval(timer);
  }, [activeAssessmentId, activeAssessmentStatus]);

  // Keep applicable tools synced when targetType changes
  const computeApplicableForType = (tType, withNetRecon) => {
    const base = [...(targetMatrix[tType] || [])];
    if (withNetRecon && ["llm_endpoint", "rag_pipeline", "web_application"].includes(tType)) {
      if (!base.includes("dig")) base.unshift("dig");
      if (!base.includes("nmap")) base.unshift("nmap");
    }
    return base;
  };

  const handleTargetTypeChange = (nextType) => {
    setTargetType(nextType);
    const applicable = computeApplicableForType(nextType, includeNetworkRecon);
    const availableFirst = applicable.filter((t) => toolsCatalog[t]?.available);
    setSelectedTools(availableFirst.length > 0 ? availableFirst : applicable);

    if (nextType === "ml_classifier") {
      setTargetInput("nids-logreg-v1");
      setScopeInput("nids-logreg-v1, nids-rf-v1");
    } else if (nextType === "network_host") {
      setTargetInput("127.0.0.1");
      setScopeInput("127.0.0.1");
      setAllowPrivateScope(true);
    } else if (nextType === "domain") {
      setTargetInput("localhost");
      setScopeInput("localhost");
      setAllowPrivateScope(true);
    }
  };

  const toggleToolSelection = (toolKey) => {
    setSelectedTools((prev) =>
      prev.includes(toolKey) ? prev.filter((k) => k !== toolKey) : [...prev, toolKey]
    );
  };

  const handleSelectSection = (secId) => {
    setActiveSection(secId);
    const el = tabRefs.current[secId];
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  };

  const handleLaunchAssessment = async (e) => {
    e.preventDefault();
    setErrorBanner("");
    if (!authorized) {
      setErrorBanner("Explicit authorization attestation is required before launching an assessment.");
      return;
    }
    const scopes = scopeInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (scopes.length === 0) {
      setErrorBanner("Provide at least one explicit authorized scope entry.");
      return;
    }

    setIsLaunching(true);
    try {
      const toolConfigs = {};
      if (selectedTools.includes("nmap") && nmapPorts.trim()) {
        toolConfigs.nmap = { ports: nmapPorts.trim() };
      }
      if (selectedTools.includes("art")) {
        toolConfigs.art = {
          evasion_eps: parseFloat(artEpsilon) || 0.2,
          poison_fraction: parseFloat(artPoisonRate) || 0.15,
        };
      }

      const res = await api.post("/assessments/", {
        scope: {
          target: targetInput.trim(),
          target_type: targetType,
          authorized,
          authorized_scope: scopes,
          allow_private_scope: allowPrivateScope,
          authorize_zone_transfer: authorizeZoneTransfer,
          enable_os_detection: enableOsDetection,
        },
        selected_tools: selectedTools.length > 0 ? selectedTools : null,
        tool_configs: toolConfigs,
        include_network_recon: includeNetworkRecon,
      });

      const detail = await api.get(`/assessments/${res.data.assessment_id}`);
      setCurrentAssessment(detail.data);
      const histRes = await api.get("/assessments/?limit=30");
      setHistoryList(histRes.data || []);
    } catch (err) {
      setErrorBanner(err.message || "Failed to launch assessment.");
    } finally {
      setIsLaunching(false);
    }
  };

  const handleCancelAssessment = async () => {
    if (!currentAssessment) return;
    try {
      const res = await api.post(`/assessments/${currentAssessment.assessment_id}/cancel`);
      setCurrentAssessment((prev) => ({ ...prev, ...res.data }));
    } catch (err) {
      setErrorBanner(err.message || "Failed to cancel assessment.");
    }
  };

  const handleSelectHistory = async (assessmentId) => {
    try {
      const res = await api.get(`/assessments/${assessmentId}`);
      setCurrentAssessment(res.data);
      setErrorBanner("");
    } catch (err) {
      setErrorBanner(err.message || "Could not load assessment details.");
    }
  };

  const handleDownloadReport = async (fmt) => {
    if (!currentAssessment) return;
    const aid = currentAssessment.assessment_id;
    try {
      if (fmt === "json") {
        const res = await api.get(`/assessments/${aid}/report/json`);
        const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `assessment_${aid}.json`;
        a.click();
        URL.revokeObjectURL(url);
        return;
      }
      const res = await api.getBlob(`/assessments/${aid}/report/${fmt}`);
      const ext = fmt === "markdown" ? "md" : fmt;
      const url = URL.createObjectURL(res.data);
      const a = document.createElement("a");
      a.href = url;
      a.download = `assessment_${aid}.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorBanner(err.message || `Failed to export ${fmt.toUpperCase()} report.`);
    }
  };

  const handleUpdateFindingValidation = async (findingId, nextStatus) => {
    if (!currentAssessment) return;
    try {
      await api.patch(`/assessments/${currentAssessment.assessment_id}/findings/${findingId}`, {
        validation_status: nextStatus,
      });
      const refreshed = await api.get(`/assessments/${currentAssessment.assessment_id}`);
      setCurrentAssessment(refreshed.data);
    } catch (err) {
      setErrorBanner(err.message || "Failed to update finding validation status.");
    }
  };

  const handleAuthorizedRetest = async (findingId) => {
    if (!currentAssessment) return;
    setRetestingId(findingId);
    setErrorBanner("");
    try {
      await api.post(`/assessments/${currentAssessment.assessment_id}/findings/${findingId}/retest`, {
        authorized: true,
      });
      const refreshed = await api.get(`/assessments/${currentAssessment.assessment_id}`);
      setCurrentAssessment(refreshed.data);
      setActiveSection("retesting");
    } catch (err) {
      setErrorBanner(err.message || "Authorised retest failed.");
    } finally {
      setRetestingId(null);
    }
  };

  // Filtered findings for current assessment
  const rawFindings = currentAssessment?.findings || [];
  const filteredFindings = rawFindings.filter((f) => {
    if (filterTarget && !String(f.target || "").toLowerCase().includes(filterTarget.toLowerCase())) {
      return false;
    }
    if (filterTool && String(f.tool_name || "").toLowerCase() !== filterTool.toLowerCase()) {
      return false;
    }
    if (filterSeverity && String(f.severity || "").toLowerCase() !== filterSeverity.toLowerCase()) {
      return false;
    }
    if (filterConfidence && String(f.confidence || "").toLowerCase() !== filterConfidence.toLowerCase()) {
      return false;
    }
    if (filterValidation && String(f.validation_status || "").toLowerCase() !== filterValidation.toLowerCase()) {
      return false;
    }
    if (filterDate && String(f.first_detected_at || "").slice(0, 10) < filterDate) {
      return false;
    }
    return true;
  });

  const applicableForCurrentForm = computeApplicableForType(targetType, includeNetworkRecon);
  const nmapRun = currentAssessment?.tool_runs?.nmap;
  const nmapFirewall = nmapRun?.structured_data?.firewall_visibility;
  const digRun = currentAssessment?.tool_runs?.dig;
  const digQueries = digRun?.structured_data?.queries || [];
  const artRun = currentAssessment?.tool_runs?.art;
  const artMetrics = artRun?.structured_data;
  const sevDist = currentAssessment?.severity_distribution || {};
  const availableCount = Object.values(toolsCatalog).filter((t) => t?.available).length;

  return (
    <div className="space-y-6">
      {/* Header & Summary KPIs */}
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <p className="kicker">Phase 2 Unified Security Suite</p>
          <h1 className="mt-1 font-display text-2xl font-semibold text-text-main">
            AI Red-Teaming, Network Recon &amp; DNS Intelligence
          </h1>
          <p className="mt-1 text-sm text-text-secondary">
            Modular orchestration for Garak, PyRIT, Promptfoo, Giskard, IBM ART, Nmap XML, and dig with strict scope enforcement.
          </p>
        </div>

        {currentAssessment && (
          <div className="flex flex-wrap items-center gap-2">
            {["running", "queued"].includes(currentAssessment.status) && (
              <button
                type="button"
                onClick={handleCancelAssessment}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#A83B42] px-3 py-1.5 font-mono text-xs text-[#A83B42] hover:bg-[#A83B42]/10"
              >
                <StopCircle size={14} /> Cancel Job
              </button>
            )}
            <button
              type="button"
              onClick={() => handleDownloadReport("pdf")}
              className="btn-outline inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-mono text-xs"
            >
              <Download size={14} /> PDF
            </button>
            <button
              type="button"
              onClick={() => handleDownloadReport("markdown")}
              className="btn-outline inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-mono text-xs"
            >
              <Download size={14} /> Markdown
            </button>
            <button
              type="button"
              onClick={() => handleDownloadReport("csv")}
              className="btn-outline inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-mono text-xs"
            >
              <Download size={14} /> CSV
            </button>
            <button
              type="button"
              onClick={() => handleDownloadReport("json")}
              className="btn-outline inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-mono text-xs"
            >
              <Download size={14} /> JSON
            </button>
          </div>
        )}
      </div>

      {errorBanner && (
        <div
          role="alert"
          className="card flex items-start gap-3 border-[#A83B42]/60 bg-[#A83B42]/10 p-4 text-sm text-text-main"
        >
          <AlertTriangle size={18} className="mt-0.5 shrink-0 text-[#A83B42]" />
          <div className="flex-1">{errorBanner}</div>
          <button
            type="button"
            onClick={() => setErrorBanner("")}
            className="font-mono text-xs text-text-secondary hover:text-text-main"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Top KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Toolchain Ready"
          value={availableCount}
          suffix="/ 7 tools"
          icon={ShieldCheck}
          accent="purple"
          trend="Live version & binary preflight"
        />
        <StatCard
          label="Active Assessment"
          value={currentAssessment ? currentAssessment.status.toUpperCase() : "IDLE"}
          icon={Clock}
          accent="blue"
          trend={currentAssessment ? `Target: ${currentAssessment.target}` : "Configure scope below"}
        />
        <StatCard
          label="Critical & High Findings"
          value={(sevDist.Critical || 0) + (sevDist.High || 0)}
          icon={ShieldAlert}
          accent="critical"
          trend={`Critical: ${sevDist.Critical || 0} · High: ${sevDist.High || 0}`}
        />
        <StatCard
          label="Total Normalised Findings"
          value={currentAssessment?.findings_count || 0}
          icon={Terminal}
          accent="medium"
          trend={`Med: ${sevDist.Medium || 0} · Low: ${sevDist.Low || 0} · Info: ${sevDist.Informational || 0}`}
        />
      </div>

      {/* Authorised Scope & Target Launch Form */}
      <form onSubmit={handleLaunchAssessment} className="card p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-border pb-3">
          <div>
            <p className="kicker">Authorised Scope Configuration</p>
            <h2 className="font-display text-lg font-semibold text-text-main">
              Create &amp; Validate Security Assessment
            </h2>
          </div>
          <span className="font-mono text-xs text-text-muted">
            Safe argv execution · Allowlist enforced
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label htmlFor={`${uid}-ttype`} className="block font-mono text-xs text-text-secondary mb-1">
              Target Classification
            </label>
            <select
              id={`${uid}-ttype`}
              value={targetType}
              onChange={(e) => handleTargetTypeChange(e.target.value)}
              className="w-full rounded-md border border-border bg-bg-secondary px-3 py-2 text-sm text-text-main"
            >
              {TARGET_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor={`${uid}-target`} className="block font-mono text-xs text-text-secondary mb-1">
              Target (Host, Domain, Endpoint URL, or Model ID)
            </label>
            {targetType === "ml_classifier" && Object.keys(builtinModels).length > 0 ? (
              <input
                id={`${uid}-target`}
                list={`${uid}-ml-models`}
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                required
                className="w-full rounded-md border border-border bg-bg-secondary px-3 py-2 font-mono text-sm text-text-main"
              />
            ) : (
              <input
                id={`${uid}-target`}
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="e.g. 127.0.0.1 or https://llm.example.com/v1/chat"
                required
                className="w-full rounded-md border border-border bg-bg-secondary px-3 py-2 font-mono text-sm text-text-main"
              />
            )}
            <datalist id={`${uid}-ml-models`}>
              {Object.keys(builtinModels).map((mId) => (
                <option key={mId} value={mId} />
              ))}
            </datalist>
          </div>

          <div>
            <label htmlFor={`${uid}-scope`} className="block font-mono text-xs text-text-secondary mb-1">
              Authorised Scope Allowlist (comma-separated)
            </label>
            <input
              id={`${uid}-scope`}
              type="text"
              value={scopeInput}
              onChange={(e) => setScopeInput(e.target.value)}
              placeholder="e.g. 127.0.0.1, *.lab.example.com, nids-logreg-v1"
              required
              className="w-full rounded-md border border-border bg-bg-secondary px-3 py-2 font-mono text-sm text-text-main"
            />
          </div>
        </div>

        {/* Applicable Tool Selector & Optional Parameters */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <p className="font-mono text-xs text-text-secondary mb-2">
              Applicable Tools for <span className="text-accent">{targetType}</span> (incompatible tools disabled automatically):
            </p>
            <div className="flex flex-wrap gap-2">
              {ALL_SEVEN_TOOLS.map((tool) => {
                const isApplicable = applicableForCurrentForm.includes(tool.key);
                const isChecked = selectedTools.includes(tool.key) && isApplicable;
                const isAvail = toolsCatalog[tool.key]?.available;
                return (
                  <button
                    key={tool.key}
                    type="button"
                    disabled={!isApplicable}
                    onClick={() => toggleToolSelection(tool.key)}
                    className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 font-mono text-xs transition ${
                      !isApplicable
                        ? "cursor-not-allowed border-border/50 opacity-40"
                        : isChecked
                        ? "border-[#C6A15B] bg-[#C6A15B]/15 text-text-main"
                        : "border-border bg-bg-secondary text-text-secondary hover:border-text-muted"
                    }`}
                  >
                    <span
                      className={`h-2 w-2 rounded-full ${
                        isAvail ? "bg-emerald-400" : "bg-amber-500"
                      }`}
                    />
                    <span>{tool.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            {applicableForCurrentForm.includes("nmap") && (
              <div className="col-span-2">
                <label htmlFor={`${uid}-ports`} className="block font-mono text-[11px] text-text-secondary mb-1">
                  Nmap TCP Ports
                </label>
                <input
                  id={`${uid}-ports`}
                  type="text"
                  value={nmapPorts}
                  onChange={(e) => setNmapPorts(e.target.value)}
                  className="w-full rounded-md border border-border bg-bg-secondary px-2.5 py-1.5 font-mono text-xs text-text-main"
                />
              </div>
            )}
            {applicableForCurrentForm.includes("art") && (
              <>
                <div>
                  <label htmlFor={`${uid}-eps`} className="block font-mono text-[11px] text-text-secondary mb-1">
                    ART Evasion Epsilon
                  </label>
                  <input
                    id={`${uid}-eps`}
                    type="number"
                    step="0.05"
                    min="0.05"
                    max="0.95"
                    value={artEpsilon}
                    onChange={(e) => setArtEpsilon(e.target.value)}
                    className="w-full rounded-md border border-border bg-bg-secondary px-2.5 py-1.5 font-mono text-xs text-text-main"
                  />
                </div>
                <div>
                  <label htmlFor={`${uid}-poison`} className="block font-mono text-[11px] text-text-secondary mb-1">
                    Poisoning Fraction
                  </label>
                  <input
                    id={`${uid}-poison`}
                    type="number"
                    step="0.05"
                    min="0.05"
                    max="0.45"
                    value={artPoisonRate}
                    onChange={(e) => setArtPoisonRate(e.target.value)}
                    className="w-full rounded-md border border-border bg-bg-secondary px-2.5 py-1.5 font-mono text-xs text-text-main"
                  />
                </div>
              </>
            )}
          </div>
        </div>

        {/* Authorization & Safety Checkboxes */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-border pt-3">
          <div className="flex flex-wrap items-center gap-4 text-xs text-text-secondary">
            <label className="inline-flex items-center gap-2 cursor-pointer text-text-main font-medium">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              I confirm explicit written authorization to assess this target &amp; scope
            </label>

            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={allowPrivateScope}
                onChange={(e) => setAllowPrivateScope(e.target.checked)}
              />
              Allow private / loopback lab target
            </label>

            {["llm_endpoint", "rag_pipeline", "web_application"].includes(targetType) && (
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeNetworkRecon}
                  onChange={(e) => setIncludeNetworkRecon(e.target.checked)}
                />
                Include Nmap + dig host recon
              </label>
            )}

            {applicableForCurrentForm.includes("dig") && (
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={authorizeZoneTransfer}
                  onChange={(e) => setAuthorizeZoneTransfer(e.target.checked)}
                />
                Authorise DNS AXFR check
              </label>
            )}

            {applicableForCurrentForm.includes("nmap") && (
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableOsDetection}
                  onChange={(e) => setEnableOsDetection(e.target.checked)}
                />
                Permit Nmap OS detection (-O)
              </label>
            )}
          </div>

          <button
            type="submit"
            disabled={isLaunching}
            className="btn-signature inline-flex items-center gap-2 rounded-md px-4 py-2 font-mono text-xs font-semibold uppercase tracking-wider disabled:opacity-50"
          >
            <Play size={14} />
            {isLaunching ? "Launching..." : "Start Authorised Assessment"}
          </button>
        </div>
      </form>

      {/* Per-Tool Status & Telemetry Matrix for All 7 Tools */}
      <section aria-label="Seven-Tool Telemetry Matrix" className="space-y-3">
        <div className="flex items-center justify-between">
          <p className="kicker">Per-Tool Availability, Version &amp; Execution Telemetry (All 7 Adapters)</p>
          {currentAssessment && (
            <span className="font-mono text-xs text-text-secondary">
              Assessment ID: <span className="text-text-main">{currentAssessment.assessment_id}</span> · Progress:{" "}
              {currentAssessment.progress || 0}%
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {ALL_SEVEN_TOOLS.map((tool) => {
            const cat = toolsCatalog[tool.key] || {};
            const run = currentAssessment?.tool_runs?.[tool.key];
            const dist = run?.severity_distribution || {};
            return (
              <div key={tool.key} className="card p-4 flex flex-col justify-between space-y-3">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs uppercase text-text-muted">{tool.group}</span>
                    <span
                      className={`inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 font-mono text-[10px] uppercase ${
                        cat.available
                          ? "border-emerald-500/40 text-emerald-300"
                          : "border-amber-500/40 text-amber-300"
                      }`}
                    >
                      {cat.available ? <CheckCircle2 size={11} /> : <XCircle size={11} />}
                      {cat.available ? `v${cat.version || "ready"}` : "Not Installed"}
                    </span>
                  </div>

                  <h3 className="mt-1 font-display text-base font-semibold text-text-main">{tool.label}</h3>
                  <p className="text-xs text-text-secondary">{tool.desc}</p>
                </div>

                <div className="border-t border-border pt-2.5 space-y-1.5 font-mono text-[11px]">
                  <div className="flex justify-between">
                    <span className="text-text-muted">Run Status:</span>
                    <span className="text-text-main uppercase">{run ? run.status : "not selected"}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-text-muted">Start / Finish:</span>
                    <span className="text-text-secondary truncate max-w-[165px]" title={`${formatIso(run?.started_at)} -> ${formatIso(run?.finished_at)}`}>
                      {run?.started_at ? `${new Date(run.started_at).toLocaleTimeString()} · ${run.duration_seconds}s` : "—"}
                    </span>
                  </div>
                  {run && (
                    <>
                      <div className="w-full bg-bg-secondary h-1.5 rounded overflow-hidden">
                        <div
                          className="bg-[#C6A15B] h-full transition-all"
                          style={{ width: `${run.progress || 0}%` }}
                        />
                      </div>
                      <div className="flex justify-between text-[10px]">
                        <span className="text-text-muted">Findings: {run.findings_count || 0}</span>
                        <span className="text-text-secondary">
                          C:{dist.Critical || 0} H:{dist.High || 0} M:{dist.Medium || 0} L:{dist.Low || 0} I:{dist.Informational || 0}
                        </span>
                      </div>
                    </>
                  )}
                  {!cat.available && cat.install_command && (
                    <p className="text-[10px] text-amber-300/90 break-all">
                      Install: <code>{cat.install_command}</code>
                    </p>
                  )}
                  {run?.errors?.length > 0 && (
                    <p className="text-[10px] text-[#A83B42] break-words">
                      Error: {run.errors[0]}
                    </p>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Single-Row Accessible Horizontal Tablist for the 7 Dashboard Sections */}
      <div>
        <div
          role="tablist"
          aria-label="Security Assessment Dashboard Sections"
          className="flex overflow-x-auto border-b border-border"
        >
          {DASHBOARD_SECTIONS.map((sec) => {
            const Icon = sec.icon;
            const selected = activeSection === sec.id;
            const tabId = `${uid}-tab-${sec.id}`;
            return (
              <button
                key={sec.id}
                ref={(node) => {
                  tabRefs.current[sec.id] = node;
                }}
                id={tabId}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => handleSelectSection(sec.id)}
                className={`relative flex-none inline-flex items-center gap-2 px-4 py-3 font-mono text-xs whitespace-nowrap border-b-[3px] transition-colors ${
                  selected
                    ? "border-[#C6A15B] text-[#C6A15B]"
                    : "border-transparent text-text-secondary hover:text-text-main"
                }`}
              >
                <Icon size={14} />
                <span>{sec.label}</span>
              </button>
            );
          })}
        </div>

        {/* SECTION 1: AI Security Assessment */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-ai-security`}
          hidden={activeSection !== "ai-security"}
        >
          <div className="card mt-4 p-5 space-y-5">
            <div>
              <p className="kicker">Section 1 · AI &amp; ML Red-Team Suite</p>
              <h2 className="font-display text-xl font-semibold text-text-main">
                AI Security &amp; Adversarial ML Robustness Assessment
              </h2>
              <p className="text-sm text-text-secondary">
                Covers LLM prompt injection &amp; jailbreak probing (Garak), multi-turn scenarios (PyRIT), prompt/RAG regression suites (Promptfoo), hallucination/leakage checks (Giskard), and ML evasion/poisoning metrics (IBM ART).
              </p>
            </div>

            {artMetrics ? (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-md border border-border bg-bg-secondary p-4 space-y-2">
                  <p className="kicker">Baseline NIDS Classifier ({artMetrics.model_id})</p>
                  <p className="font-display text-2xl font-semibold text-text-main">
                    {(artMetrics.baseline_metrics.clean_accuracy * 100).toFixed(1)}%
                  </p>
                  <p className="font-mono text-xs text-text-secondary">
                    Clean F1: {(artMetrics.baseline_metrics.clean_f1 * 100).toFixed(1)}% · Family: {artMetrics.model_family}
                  </p>
                </div>

                <div className="rounded-md border border-border bg-bg-secondary p-4 space-y-2">
                  <p className="kicker">IBM ART Adversarial Evasion</p>
                  <p className="font-display text-2xl font-semibold text-[#B5692B]">
                    {(artMetrics.evasion_evaluation.adversarial_accuracy * 100).toFixed(1)}%
                  </p>
                  <p className="font-mono text-xs text-text-secondary">
                    {artMetrics.evasion_evaluation.attack_method} · Intrusion Evasion Rate:{" "}
                    {(artMetrics.evasion_evaluation.intrusion_evasion_rate * 100).toFixed(1)}% (mean L2:{" "}
                    {artMetrics.evasion_evaluation.mean_l2_perturbation})
                  </p>
                </div>

                <div className="rounded-md border border-border bg-bg-secondary p-4 space-y-2">
                  <p className="kicker">Poisoning Resilience ({artMetrics.poisoning_evaluation.contamination_fraction * 100}% Label Flip)</p>
                  <p className="font-display text-2xl font-semibold text-text-main">
                    {(artMetrics.poisoning_evaluation.post_poisoning_accuracy * 100).toFixed(1)}%
                  </p>
                  <p className="font-mono text-xs text-text-secondary">
                    Accuracy Drop: {(artMetrics.poisoning_evaluation.accuracy_degradation * 100).toFixed(1)} pp ({artMetrics.poisoning_evaluation.flipped_training_samples} poisoned samples)
                  </p>
                </div>
              </div>
            ) : (
              <div className="rounded-md border border-border bg-bg-secondary p-4 text-xs font-mono text-text-secondary">
                Run an assessment targeting <code>nids-logreg-v1</code> or <code>nids-rf-v1</code> (ML Classifier) or an authorised LLM/RAG endpoint to populate live AI security metrics here.
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {["garak", "pyrit", "promptfoo", "giskard", "art"].map((tKey) => {
                const tr = currentAssessment?.tool_runs?.[tKey];
                const cat = toolsCatalog[tKey] || {};
                return (
                  <div key={tKey} className="rounded-md border border-border bg-bg-secondary p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold uppercase text-text-main">{tKey}</span>
                      <span className="font-mono text-xs text-text-muted">
                        {tr ? `Status: ${tr.status}` : cat.available ? "Installed · Idle" : "Not Installed"}
                      </span>
                    </div>
                    {tr?.evidence_files?.length > 0 && (
                      <p className="font-mono text-[11px] text-text-secondary break-all">
                        Evidence Artifact: {tr.evidence_files.join(", ")}
                      </p>
                    )}
                    {tr?.errors?.length > 0 && (
                      <p className="font-mono text-[11px] text-[#A83B42]">{tr.errors.join(" | ")}</p>
                    )}
                    {!tr && (
                      <p className="text-xs text-text-muted">
                        Supported target types: {(cat.supported_target_types || []).join(", ") || "AI/ML targets"}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* SECTION 2: Network Reconnaissance (Nmap XML & Firewall Visibility) */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-network-recon`}
          hidden={activeSection !== "network-recon"}
        >
          <div className="card mt-4 p-5 space-y-5">
            <div>
              <p className="kicker">Section 2 · Nmap XML &amp; Firewall Visibility</p>
              <h2 className="font-display text-xl font-semibold text-text-main">
                Network Reconnaissance &amp; Vantage-Point Firewall Visibility
              </h2>
            </div>

            <div className="flex items-start gap-3 rounded-md border border-border bg-bg-secondary p-3.5 text-xs text-text-secondary">
              <Info size={16} className="mt-0.5 shrink-0 text-[#C6A15B]" />
              <p>
                {nmapFirewall?.scanner_position_note ||
                  "External scanning only reveals port and service states visible from the scanner's network position. Nmap does not bypass firewalls. Use an approved internal scan or owner-provided firewall telemetry when deeper visibility is required."}
              </p>
            </div>

            {nmapFirewall ? (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                  <div className="rounded-md border border-border bg-bg-secondary p-3">
                    <p className="kicker">Open Ports</p>
                    <p className="mt-1 font-display text-2xl text-emerald-300">{nmapFirewall.open_ports?.length || 0}</p>
                  </div>
                  <div className="rounded-md border border-border bg-bg-secondary p-3">
                    <p className="kicker">Filtered Ports</p>
                    <p className="mt-1 font-display text-2xl text-amber-300">
                      {(nmapFirewall.filtered_ports?.length || 0) + (nmapFirewall.extra_port_counts?.filtered || 0)}
                    </p>
                  </div>
                  <div className="rounded-md border border-border bg-bg-secondary p-3">
                    <p className="kicker">Closed Ports</p>
                    <p className="mt-1 font-display text-2xl text-text-main">
                      {(nmapFirewall.closed_ports?.length || 0) + (nmapFirewall.extra_port_counts?.closed || 0)}
                    </p>
                  </div>
                  <div className="rounded-md border border-border bg-bg-secondary p-3">
                    <p className="kicker">Open|Filtered</p>
                    <p className="mt-1 font-display text-2xl text-text-main">
                      {(nmapFirewall.open_filtered_ports?.length || 0) + (nmapFirewall.extra_port_counts?.["open|filtered"] || 0)}
                    </p>
                  </div>
                  <div className="rounded-md border border-border bg-bg-secondary p-3">
                    <p className="kicker">Unfiltered</p>
                    <p className="mt-1 font-display text-2xl text-text-main">
                      {(nmapFirewall.unfiltered_ports?.length || 0) + (nmapFirewall.extra_port_counts?.unfiltered || 0)}
                    </p>
                  </div>
                </div>

                <div className="font-mono text-xs text-text-secondary">
                  <strong className="text-text-main">Nmap Packet Reasons Observed:</strong>{" "}
                  {Object.entries(nmapFirewall.reasons_summary || {})
                    .map(([reason, cnt]) => `${reason}: ${cnt}`)
                    .join(" · ") || "None recorded"}
                </div>

                <div
                  tabIndex={0}
                  role="region"
                  aria-labelledby={`${uid}-nmap-caption`}
                  className="overflow-auto max-w-full rounded-md border border-border"
                >
                  <table className="w-full text-left text-xs font-mono">
                    <caption id={`${uid}-nmap-caption`} className="sr-only">
                      Nmap Port and Reachable Service Visibility Table
                    </caption>
                    <thead className="sticky top-0 z-10 bg-bg-secondary text-text-muted uppercase">
                      <tr>
                        <th scope="col" className="px-3 py-2.5">Port</th>
                        <th scope="col" className="px-3 py-2.5">State</th>
                        <th scope="col" className="px-3 py-2.5">Nmap Reason</th>
                        <th scope="col" className="px-3 py-2.5">Service / Version</th>
                        <th scope="col" className="px-3 py-2.5">HTTP / TLS Scripts</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {[
                        ...(nmapFirewall.open_ports || []),
                        ...(nmapFirewall.filtered_ports || []),
                        ...(nmapFirewall.closed_ports || []),
                        ...(nmapFirewall.open_filtered_ports || []),
                        ...(nmapFirewall.unfiltered_ports || []),
                      ].map((p) => (
                        <tr key={`${p.port}-${p.protocol}`}>
                          <th scope="row" className="px-3 py-2 text-text-main">
                            {p.port}/{p.protocol}
                          </th>
                          <td className="px-3 py-2 uppercase text-accent">{p.state}</td>
                          <td className="px-3 py-2 text-text-secondary">{p.reason || "—"}</td>
                          <td className="px-3 py-2 text-text-main">
                            {[p.service, p.product, p.version].filter(Boolean).join(" ") || "—"}
                          </td>
                          <td className="px-3 py-2 text-text-secondary max-w-md truncate">
                            {Object.entries(p.scripts || {})
                              .map(([k, v]) => `${k}: ${v}`)
                              .join(" | ") || "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : (
              <p className="font-mono text-xs text-text-secondary">
                No Nmap XML telemetry in the selected assessment. Run an assessment on an authorised Network Host or Domain target to view port states and firewall visibility.
              </p>
            )}
          </div>
        </div>

        {/* SECTION 3: DNS Intelligence (dig) */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-dns-intel`}
          hidden={activeSection !== "dns-intel"}
        >
          <div className="card mt-4 p-5 space-y-4">
            <div>
              <p className="kicker">Section 3 · BIND dig DNS &amp; DNSSEC Telemetry</p>
              <h2 className="font-display text-xl font-semibold text-text-main">
                DNS Intelligence Collection (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DNSKEY, DNSSEC, Trace)
              </h2>
            </div>

            {digQueries.length > 0 ? (
              <div
                tabIndex={0}
                role="region"
                aria-labelledby={`${uid}-dig-caption`}
                className="overflow-auto max-w-full rounded-md border border-border"
              >
                <table className="w-full text-left text-xs font-mono">
                  <caption id={`${uid}-dig-caption`} className="sr-only">
                    dig DNS Query Responses Table
                  </caption>
                  <thead className="sticky top-0 z-10 bg-bg-secondary text-text-muted uppercase">
                    <tr>
                      <th scope="col" className="px-3 py-2.5">Type</th>
                      <th scope="col" className="px-3 py-2.5">Query Name</th>
                      <th scope="col" className="px-3 py-2.5">RCODE</th>
                      <th scope="col" className="px-3 py-2.5">Status</th>
                      <th scope="col" className="px-3 py-2.5">TTL</th>
                      <th scope="col" className="px-3 py-2.5">Nameserver</th>
                      <th scope="col" className="px-3 py-2.5">DNSSEC</th>
                      <th scope="col" className="px-3 py-2.5">Record Values</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {digQueries.map((q, idx) => (
                      <tr key={`${q.query_type}-${idx}`}>
                        <th scope="row" className="px-3 py-2 text-accent">{q.query_type}</th>
                        <td className="px-3 py-2 text-text-main">{q.query_name}</td>
                        <td className="px-3 py-2 text-text-secondary">{q.dns_response}</td>
                        <td className="px-3 py-2 uppercase text-text-secondary">{q.query_status}</td>
                        <td className="px-3 py-2 text-text-secondary">{q.ttl ?? "—"}</td>
                        <td className="px-3 py-2 text-text-secondary">{q.nameserver || "—"}</td>
                        <td className="px-3 py-2 text-text-secondary">
                          {q.dnssec_info?.rrsig_present
                            ? `RRSIG (${q.dnssec_info.rrsig_count || 1})`
                            : q.dnssec_info?.ad_flag
                            ? "AD=1"
                            : "Unsigned"}
                        </td>
                        <td className="px-3 py-2 text-text-main max-w-md break-all">
                          {(q.record_values || []).slice(0, 4).join("; ") || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="font-mono text-xs text-text-secondary">
                No dig DNS telemetry in the selected assessment. Run an assessment on an authorised Domain or Network Host to inspect DNS &amp; DNSSEC records.
              </p>
            )}
          </div>
        </div>

        {/* SECTION 4: Assessment History */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-history`}
          hidden={activeSection !== "history"}
        >
          <div className="card mt-4 p-5 space-y-4">
            <div>
              <p className="kicker">Section 4 · Owner-Scoped Archive</p>
              <h2 className="font-display text-xl font-semibold text-text-main">Assessment History</h2>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby={`${uid}-hist-caption`}
              className="overflow-auto max-w-full rounded-md border border-border"
            >
              <table className="w-full text-left text-xs font-mono">
                <caption id={`${uid}-hist-caption`} className="sr-only">
                  Past Security Assessments Table
                </caption>
                <thead className="sticky top-0 z-10 bg-bg-secondary text-text-muted uppercase">
                  <tr>
                    <th scope="col" className="px-3 py-2.5">Assessment ID</th>
                    <th scope="col" className="px-3 py-2.5">Target</th>
                    <th scope="col" className="px-3 py-2.5">Type</th>
                    <th scope="col" className="px-3 py-2.5">Tools</th>
                    <th scope="col" className="px-3 py-2.5">Status</th>
                    <th scope="col" className="px-3 py-2.5">Findings</th>
                    <th scope="col" className="px-3 py-2.5">Started</th>
                    <th scope="col" className="px-3 py-2.5">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {historyList.map((item) => (
                    <tr key={item.assessment_id}>
                      <th scope="row" className="px-3 py-2 text-accent">{item.assessment_id}</th>
                      <td className="px-3 py-2 text-text-main">{item.target}</td>
                      <td className="px-3 py-2 text-text-secondary">{item.target_type}</td>
                      <td className="px-3 py-2 text-text-secondary">
                        {(item.applicable_tools || []).join(", ")}
                      </td>
                      <td className="px-3 py-2 uppercase text-text-main">{item.status}</td>
                      <td className="px-3 py-2 text-text-main">{item.findings_count ?? 0}</td>
                      <td className="px-3 py-2 text-text-secondary">{formatIso(item.started_at)}</td>
                      <td className="px-3 py-2">
                        <button
                          type="button"
                          onClick={() => handleSelectHistory(item.assessment_id)}
                          className="btn-outline rounded px-2.5 py-1 text-[11px]"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                  {historyList.length === 0 && (
                    <tr>
                      <td colSpan={8} className="px-3 py-6 text-center text-text-muted">
                        No assessments recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* SECTION 5: Findings and Evidence (with 6 filters) */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-findings`}
          hidden={activeSection !== "findings"}
        >
          <div className="card mt-4 p-5 space-y-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="kicker">Section 5 · Unified 20-Field Normalisation</p>
                <h2 className="font-display text-xl font-semibold text-text-main">
                  Normalised Findings &amp; Redacted Evidence ({filteredFindings.length})
                </h2>
              </div>
              <span className="font-mono text-xs text-text-muted">
                Severity &amp; Confidence tracked independently
              </span>
            </div>

            {/* 6 Required Filters: Target, Tool, Severity, Confidence, Date, Validation Status */}
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6 rounded-md border border-border bg-bg-secondary p-3">
              <input
                type="text"
                aria-label="Filter by target"
                placeholder="Filter target..."
                value={filterTarget}
                onChange={(e) => setFilterTarget(e.target.value)}
                className="rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-main"
              />
              <select
                aria-label="Filter by tool"
                value={filterTool}
                onChange={(e) => setFilterTool(e.target.value)}
                className="rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-main"
              >
                <option value="">All Tools</option>
                {ALL_SEVEN_TOOLS.map((t) => (
                  <option key={t.key} value={t.key}>
                    {t.label}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filter by severity"
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value)}
                className="rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-main"
              >
                <option value="">All Severities</option>
                {["Critical", "High", "Medium", "Low", "Informational"].map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filter by confidence"
                value={filterConfidence}
                onChange={(e) => setFilterConfidence(e.target.value)}
                className="rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-main"
              >
                <option value="">All Confidence</option>
                {["High", "Medium", "Low"].map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
              <input
                type="date"
                aria-label="Filter from date"
                value={filterDate}
                onChange={(e) => setFilterDate(e.target.value)}
                className="rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-main"
              />
              <select
                aria-label="Filter by validation status"
                value={filterValidation}
                onChange={(e) => setFilterValidation(e.target.value)}
                className="rounded border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-main"
              >
                <option value="">All Statuses</option>
                {["Confirmed", "Potential", "Informational", "Fixed", "False Positive", "Incomplete"].map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-3">
              {filteredFindings.map((f) => {
                const isOpen = expandedFindingId === f.finding_id;
                return (
                  <div key={f.finding_id} className="rounded-md border border-border bg-bg-secondary p-4 space-y-3">
                    <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge level={mapSeverityBadgeLevel(f.severity)} />
                          <span className="rounded border border-border px-2 py-0.5 font-mono text-[10px] uppercase text-text-secondary">
                            Tool: {f.tool_name}
                          </span>
                          <span className="rounded border border-border px-2 py-0.5 font-mono text-[10px] uppercase text-text-secondary">
                            Confidence: {f.confidence} ({f.confidence_score}%)
                          </span>
                          <span className="rounded border border-border px-2 py-0.5 font-mono text-[10px] uppercase text-accent">
                            {f.validation_status}
                          </span>
                          <span className="rounded border border-border px-2 py-0.5 font-mono text-[10px] uppercase text-text-muted">
                            Retest: {f.retest_status}
                          </span>
                        </div>
                        <h3 className="font-display text-base font-semibold text-text-main">{f.title}</h3>
                        <p className="font-mono text-xs text-text-muted">
                          ID: {f.finding_id} · Component: {f.affected_component} · Detected: {formatIso(f.first_detected_at)}
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleUpdateFindingValidation(f.finding_id, "Fixed")}
                          className="btn-outline rounded px-2.5 py-1 font-mono text-xs"
                        >
                          Mark Fixed
                        </button>
                        <button
                          type="button"
                          disabled={retestingId === f.finding_id}
                          onClick={() => handleAuthorizedRetest(f.finding_id)}
                          className="btn-signature rounded px-2.5 py-1 font-mono text-xs font-semibold disabled:opacity-50"
                        >
                          {retestingId === f.finding_id ? "Retesting..." : "Authorised Retest"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setExpandedFindingId(isOpen ? null : f.finding_id)}
                          className="btn-outline inline-flex items-center gap-1 rounded px-2.5 py-1 font-mono text-xs"
                        >
                          {isOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                          Evidence
                        </button>
                      </div>
                    </div>

                    <p className="text-sm text-text-secondary">{f.description}</p>

                    {isOpen && (
                      <div className="border-t border-border pt-3 space-y-3 text-xs">
                        <div className="grid grid-cols-1 gap-3 md:grid-cols-3 font-mono">
                          <div>
                            <span className="text-text-muted block">OWASP Mapping</span>
                            <span className="text-text-main">{f.owasp_mapping || "Not applicable"}</span>
                          </div>
                          <div>
                            <span className="text-text-muted block">Verified CWE / CVE</span>
                            <span className="text-text-main">
                              {(f.cwe_cve_references || []).join(", ") || "None (never fabricated)"}
                            </span>
                          </div>
                          <div>
                            <span className="text-text-muted block">MITRE ATT&amp;CK / ATLAS</span>
                            <span className="text-text-main">
                              {f.mitre_attack_mapping?.technique_id
                                ? `${f.mitre_attack_mapping.technique_id} — ${f.mitre_attack_mapping.technique_name || f.mitre_attack_mapping.name || ""}`
                                : "Informational"}
                            </span>
                          </div>
                        </div>

                        <div>
                          <p className="font-mono text-text-muted mb-1">Potential Impact:</p>
                          <p className="text-text-secondary">{f.potential_impact}</p>
                        </div>

                        <div>
                          <p className="font-mono text-text-muted mb-1">Remediation:</p>
                          <p className="text-text-main">{f.remediation}</p>
                        </div>

                        {f.reproduction_steps?.length > 0 && (
                          <div>
                            <p className="font-mono text-text-muted mb-1">Reproduction / Verification Steps:</p>
                            <ol className="list-decimal list-inside space-y-0.5 text-text-secondary font-mono">
                              {f.reproduction_steps.map((step, sIdx) => (
                                <li key={sIdx}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        )}

                        <div>
                          <p className="font-mono text-text-muted mb-1">Structured Redacted Evidence:</p>
                          <pre className="overflow-auto rounded border border-border bg-bg-card p-3 font-mono text-[11px] text-text-secondary max-h-56">
                            {JSON.stringify(f.evidence, null, 2)}
                          </pre>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}

              {filteredFindings.length === 0 && (
                <p className="font-mono text-xs text-text-muted py-4 text-center">
                  No findings match the current filter criteria.
                </p>
              )}
            </div>
          </div>
        </div>

        {/* SECTION 6: Remediation Recommendations */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-remediation`}
          hidden={activeSection !== "remediation"}
        >
          <div className="card mt-4 p-5 space-y-4">
            <div>
              <p className="kicker">Section 6 · Evidence-Grounded Playbooks</p>
              <h2 className="font-display text-xl font-semibold text-text-main">
                Prioritised AI Explanations &amp; Remediation Recommendations
              </h2>
            </div>

            <div className="space-y-3">
              {(currentAssessment?.remediation_plan || []).map((rec) => (
                <div key={rec.finding_id} className="rounded-md border border-border bg-bg-secondary p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-accent">{rec.priority}</span>
                    <span className="font-mono text-xs text-text-muted">
                      {rec.tool_name.toUpperCase()} · {rec.affected_component}
                    </span>
                  </div>
                  <h3 className="font-display text-base font-semibold text-text-main">{rec.title}</h3>
                  <p className="text-xs text-text-secondary">{rec.ai_explanation}</p>
                  <div className="rounded border border-border bg-bg-card p-3 text-xs text-text-main">
                    <strong className="font-mono text-accent block mb-1">Recommended Fix:</strong>
                    {rec.recommended_fix}
                  </div>
                </div>
              ))}
              {(!currentAssessment?.remediation_plan || currentAssessment.remediation_plan.length === 0) && (
                <p className="font-mono text-xs text-text-muted">
                  Launch an assessment to generate prioritised, evidence-backed remediation recommendations.
                </p>
              )}
            </div>
          </div>
        </div>

        {/* SECTION 7: Retesting Results */}
        <div
          role="tabpanel"
          aria-labelledby={`${uid}-tab-retesting`}
          hidden={activeSection !== "retesting"}
        >
          <div className="card mt-4 p-5 space-y-4">
            <div>
              <p className="kicker">Section 7 · Fix Verification Audit Trail</p>
              <h2 className="font-display text-xl font-semibold text-text-main">
                Authorised Retesting Results
              </h2>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby={`${uid}-retest-caption`}
              className="overflow-auto max-w-full rounded-md border border-border"
            >
              <table className="w-full text-left text-xs font-mono">
                <caption id={`${uid}-retest-caption`} className="sr-only">
                  Authorised Finding Retesting Results Table
                </caption>
                <thead className="sticky top-0 z-10 bg-bg-secondary text-text-muted uppercase">
                  <tr>
                    <th scope="col" className="px-3 py-2.5">Retest ID</th>
                    <th scope="col" className="px-3 py-2.5">Finding</th>
                    <th scope="col" className="px-3 py-2.5">Tool</th>
                    <th scope="col" className="px-3 py-2.5">Outcome</th>
                    <th scope="col" className="px-3 py-2.5">Validation</th>
                    <th scope="col" className="px-3 py-2.5">Duration</th>
                    <th scope="col" className="px-3 py-2.5">Finished At</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {(currentAssessment?.retest_history || []).map((rt) => (
                    <tr key={rt.retest_id}>
                      <th scope="row" className="px-3 py-2 text-accent">{rt.retest_id}</th>
                      <td className="px-3 py-2 text-text-main">{rt.finding_title}</td>
                      <td className="px-3 py-2 uppercase text-text-secondary">{rt.tool_name}</td>
                      <td className="px-3 py-2 text-text-main font-semibold">{rt.retest_status}</td>
                      <td className="px-3 py-2 text-text-secondary">{rt.validation_status}</td>
                      <td className="px-3 py-2 text-text-secondary">{rt.duration_seconds}s</td>
                      <td className="px-3 py-2 text-text-secondary">{formatIso(rt.finished_at)}</td>
                    </tr>
                  ))}
                  {(!currentAssessment?.retest_history || currentAssessment.retest_history.length === 0) && (
                    <tr>
                      <td colSpan={7} className="px-3 py-6 text-center text-text-muted">
                        No retests executed yet. Mark a finding as Fixed in Section 5 and click &ldquo;Authorised Retest&rdquo;.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
