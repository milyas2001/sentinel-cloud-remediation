import React, { useState, useEffect } from "react";
import { ComplianceScore } from "./components/ComplianceScore";
import { RemediationTimeline } from "./components/RemediationTimeline";
import { BlastRadiusGraph } from "./components/BlastRadiusGraph";
import { RLTrainingProgress } from "./components/RLTrainingProgress";

const API_BASE = import.meta.env.VITE_API_URL || "/api/v1";

interface Finding {
  rule_id: string;
  title: string;
  severity: string;
  service: string;
  resource_id: string | null;
  description: string;
}

interface ComplianceData {
  scores: Record<string, number>;
  overall_score: number;
  total_findings: number;
}

export default function App() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [compliance, setCompliance] = useState<ComplianceData | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [activeTab, setActiveTab] = useState<
    "overview" | "findings" | "training" | "blast"
  >("overview");

  const runScan = async () => {
    setIsScanning(true);
    try {
      const res = await fetch(`${API_BASE}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ region: "us-east-1" }),
      });
      const data = await res.json();
      setFindings(data);

      const compRes = await fetch(`${API_BASE}/compliance/scores`);
      const compData = await compRes.json();
      setCompliance(compData);
    } catch (err) {
      console.error("Scan failed:", err);
      // Use demo data
      setFindings(DEMO_FINDINGS);
      setCompliance(DEMO_COMPLIANCE);
    } finally {
      setIsScanning(false);
    }
  };

  useEffect(() => {
    // Load demo data on mount
    setFindings(DEMO_FINDINGS);
    setCompliance(DEMO_COMPLIANCE);
  }, []);

  const severityCounts = findings.reduce(
    (acc, f) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    },
    {} as Record<string, number>
  );

  const tabs = [
    { id: "overview" as const, label: "Overview" },
    { id: "findings" as const, label: "Findings" },
    { id: "training" as const, label: "RL Training" },
    { id: "blast" as const, label: "Blast Radius" },
  ];

  return (
    <div className="min-h-screen bg-[#0a0e17]">
      {/* Header */}
      <header className="border-b border-sentinel-border bg-sentinel-panel/50 backdrop-blur-sm sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-gradient-to-br from-cyan-400 to-blue-600 rounded-lg flex items-center justify-center">
              <span className="text-white font-bold text-sm">S</span>
            </div>
            <div>
              <h1 className="text-xl font-bold text-white tracking-tight">
                SENTINEL
              </h1>
              <p className="text-xs text-gray-500">
                Autonomous Cloud Security Posture Remediation
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2 text-sm">
              <span className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
              <span className="text-gray-400">System Active</span>
            </div>
            <button
              onClick={runScan}
              disabled={isScanning}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:bg-gray-700 text-white rounded-lg text-sm font-medium transition-colors"
            >
              {isScanning ? "Scanning..." : "Run Scan"}
            </button>
          </div>
        </div>

        {/* Tabs */}
        <div className="max-w-7xl mx-auto px-6">
          <nav className="flex gap-1">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-4 py-2 text-sm font-medium rounded-t-lg transition-colors ${
                  activeTab === tab.id
                    ? "bg-sentinel-panel text-cyan-400 border-t border-x border-sentinel-border"
                    : "text-gray-500 hover:text-gray-300"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl mx-auto px-6 py-6">
        {activeTab === "overview" && (
          <div className="space-y-6">
            {/* Severity Cards */}
            <div className="grid grid-cols-4 gap-4">
              <SeverityCard
                label="Critical"
                count={severityCounts["CRITICAL"] || 0}
                color="red"
              />
              <SeverityCard
                label="High"
                count={severityCounts["HIGH"] || 0}
                color="orange"
              />
              <SeverityCard
                label="Medium"
                count={severityCounts["MEDIUM"] || 0}
                color="yellow"
              />
              <SeverityCard
                label="Low"
                count={severityCounts["LOW"] || 0}
                color="blue"
              />
            </div>

            {/* Compliance Gauges */}
            {compliance && <ComplianceScore data={compliance} />}

            {/* Remediation Timeline */}
            <RemediationTimeline findings={findings} />
          </div>
        )}

        {activeTab === "findings" && (
          <FindingsTable findings={findings} />
        )}

        {activeTab === "training" && <RLTrainingProgress />}

        {activeTab === "blast" && <BlastRadiusGraph />}
      </main>
    </div>
  );
}

/* ── Sub-components ──────────────────────────────────────────────────────── */

function SeverityCard({
  label,
  count,
  color,
}: {
  label: string;
  count: number;
  color: string;
}) {
  const colorMap: Record<string, string> = {
    red: "from-red-500/20 to-red-900/10 border-red-500/30 text-red-400",
    orange:
      "from-orange-500/20 to-orange-900/10 border-orange-500/30 text-orange-400",
    yellow:
      "from-yellow-500/20 to-yellow-900/10 border-yellow-500/30 text-yellow-400",
    blue: "from-blue-500/20 to-blue-900/10 border-blue-500/30 text-blue-400",
  };

  return (
    <div
      className={`bg-gradient-to-br ${colorMap[color]} border rounded-xl p-4`}
    >
      <p className="text-sm text-gray-400 mb-1">{label}</p>
      <p className="text-3xl font-bold font-mono">{count}</p>
    </div>
  );
}

function FindingsTable({ findings }: { findings: Finding[] }) {
  const severityColor: Record<string, string> = {
    CRITICAL: "text-red-400 bg-red-500/10",
    HIGH: "text-orange-400 bg-orange-500/10",
    MEDIUM: "text-yellow-400 bg-yellow-500/10",
    LOW: "text-blue-400 bg-blue-500/10",
    INFO: "text-gray-400 bg-gray-500/10",
  };

  return (
    <div className="bg-sentinel-panel border border-sentinel-border rounded-xl overflow-hidden">
      <div className="px-6 py-4 border-b border-sentinel-border">
        <h2 className="text-lg font-semibold text-white">
          Scan Findings ({findings.length})
        </h2>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-gray-500 text-left border-b border-sentinel-border">
              <th className="px-6 py-3 font-medium">Rule</th>
              <th className="px-6 py-3 font-medium">Severity</th>
              <th className="px-6 py-3 font-medium">Service</th>
              <th className="px-6 py-3 font-medium">Resource</th>
              <th className="px-6 py-3 font-medium">Title</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f, i) => (
              <tr
                key={i}
                className="border-b border-sentinel-border/50 hover:bg-white/[0.02] transition-colors"
              >
                <td className="px-6 py-3 font-mono text-cyan-400">
                  {f.rule_id}
                </td>
                <td className="px-6 py-3">
                  <span
                    className={`px-2 py-0.5 rounded text-xs font-medium ${
                      severityColor[f.severity] || ""
                    }`}
                  >
                    {f.severity}
                  </span>
                </td>
                <td className="px-6 py-3 text-gray-300">{f.service}</td>
                <td className="px-6 py-3 font-mono text-gray-400 text-xs">
                  {f.resource_id || "N/A"}
                </td>
                <td className="px-6 py-3 text-gray-300">{f.title}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── Demo Data ───────────────────────────────────────────────────────────── */

const DEMO_FINDINGS: Finding[] = [
  { rule_id: "CIS-4.1", title: "SG allows SSH from 0.0.0.0/0", severity: "CRITICAL", service: "EC2", resource_id: "sg-0a1b2c3d", description: "Open SSH" },
  { rule_id: "CIS-2.1.4", title: "S3 public access not blocked", severity: "CRITICAL", service: "S3", resource_id: "my-data-bucket", description: "Public" },
  { rule_id: "CIS-RDS-1", title: "RDS publicly accessible", severity: "CRITICAL", service: "RDS", resource_id: "prod-db", description: "Public RDS" },
  { rule_id: "CIS-3.1", title: "No multi-region CloudTrail", severity: "CRITICAL", service: "CloudTrail", resource_id: null, description: "No trail" },
  { rule_id: "CIS-1.2", title: "IAM user without MFA", severity: "HIGH", service: "IAM", resource_id: "dev-user", description: "No MFA" },
  { rule_id: "CIS-2.1.3", title: "S3 bucket not encrypted", severity: "HIGH", service: "S3", resource_id: "logs-bucket", description: "No encryption" },
  { rule_id: "CIS-4.4", title: "VPC flow logs disabled", severity: "HIGH", service: "VPC", resource_id: "vpc-abc123", description: "No flow logs" },
  { rule_id: "CIS-EC2-2", title: "EC2 not using IMDSv2", severity: "HIGH", service: "EC2", resource_id: "i-0abc123", description: "IMDSv1" },
  { rule_id: "CIS-1.5", title: "Password policy weak", severity: "MEDIUM", service: "IAM", resource_id: "password-policy", description: "Weak policy" },
  { rule_id: "CIS-KMS-1", title: "KMS key rotation disabled", severity: "MEDIUM", service: "KMS", resource_id: "key-abc", description: "No rotation" },
  { rule_id: "CIS-MON-1", title: "Log group no retention", severity: "LOW", service: "CloudWatch", resource_id: "/aws/lambda/fn", description: "Infinite retention" },
];

const DEMO_COMPLIANCE: ComplianceData = {
  scores: { cis: 62.4, soc2: 68.1, hipaa: 55.7 },
  overall_score: 62.1,
  total_findings: 11,
};
