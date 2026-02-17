import React from "react";

interface ComplianceData {
  scores: Record<string, number>;
  overall_score: number;
  total_findings: number;
}

interface Props {
  data: ComplianceData;
}

export function ComplianceScore({ data }: Props) {
  const frameworks = [
    { key: "cis", label: "CIS Benchmark", color: "#06b6d4" },
    { key: "soc2", label: "SOC 2 Type II", color: "#8b5cf6" },
    { key: "hipaa", label: "HIPAA", color: "#10b981" },
  ];

  return (
    <div className="bg-sentinel-panel border border-sentinel-border rounded-xl p-6">
      <div className="flex items-center justify-between mb-6">
        <h2 className="text-lg font-semibold text-white">Compliance Posture</h2>
        <span className="text-sm text-gray-500">
          {data.total_findings} findings
        </span>
      </div>

      <div className="grid grid-cols-3 gap-6">
        {frameworks.map(({ key, label, color }) => {
          const score = data.scores[key] || 0;
          return (
            <GaugeCard
              key={key}
              label={label}
              score={score}
              color={color}
            />
          );
        })}
      </div>

      {/* Overall Score Bar */}
      <div className="mt-6 pt-4 border-t border-sentinel-border">
        <div className="flex items-center justify-between mb-2">
          <span className="text-sm text-gray-400">Overall Score</span>
          <span className="text-sm font-mono font-bold text-white">
            {data.overall_score.toFixed(1)}%
          </span>
        </div>
        <div className="h-2 bg-gray-800 rounded-full overflow-hidden">
          <div
            className="h-full rounded-full transition-all duration-1000 ease-out"
            style={{
              width: `${data.overall_score}%`,
              background: `linear-gradient(to right, #ef4444, #f59e0b, #10b981)`,
            }}
          />
        </div>
      </div>
    </div>
  );
}

function GaugeCard({
  label,
  score,
  color,
}: {
  label: string;
  score: number;
  color: string;
}) {
  const radius = 60;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const getStatus = (s: number) => {
    if (s >= 90) return { text: "PASS", color: "text-green-400" };
    if (s >= 70) return { text: "WARN", color: "text-yellow-400" };
    return { text: "FAIL", color: "text-red-400" };
  };

  const status = getStatus(score);

  return (
    <div className="flex flex-col items-center">
      <div className="relative w-36 h-36">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 140 140">
          {/* Background circle */}
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke="#1f2937"
            strokeWidth="8"
          />
          {/* Score arc */}
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-1000 ease-out"
            style={{ filter: `drop-shadow(0 0 6px ${color}40)` }}
          />
        </svg>
        {/* Score text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-bold font-mono text-white">
            {score.toFixed(0)}
          </span>
          <span className="text-xs text-gray-500">%</span>
        </div>
      </div>
      <span className="mt-2 text-sm text-gray-300 font-medium">{label}</span>
      <span className={`text-xs font-bold ${status.color}`}>
        {status.text}
      </span>
    </div>
  );
}
