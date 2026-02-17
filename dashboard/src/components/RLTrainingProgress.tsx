import React, { useState } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  AreaChart,
  Area,
} from "recharts";

// Synthetic training data for visualization
function generateTrainingData() {
  const data = [];
  for (let i = 0; i < 100; i++) {
    const step = i * 500;
    // Simulate learning curve: reward increases, loss decreases
    const noise = (Math.random() - 0.5) * 2;
    const reward =
      -5 + 8 * (1 - Math.exp(-i / 30)) + noise * Math.exp(-i / 50);
    const policyLoss =
      0.5 * Math.exp(-i / 40) + 0.02 + (Math.random() - 0.5) * 0.05;
    const valueLoss =
      1.0 * Math.exp(-i / 35) + 0.05 + (Math.random() - 0.5) * 0.08;
    const entropy =
      2.0 * Math.exp(-i / 60) + 0.3 + (Math.random() - 0.5) * 0.1;
    const findingsFixed = Math.min(
      10,
      Math.floor(2 + 8 * (1 - Math.exp(-i / 25)) + Math.random() * 1.5)
    );

    data.push({
      step,
      reward: Math.round(reward * 100) / 100,
      policyLoss: Math.round(policyLoss * 1000) / 1000,
      valueLoss: Math.round(valueLoss * 1000) / 1000,
      entropy: Math.round(entropy * 1000) / 1000,
      findingsFixed,
      complianceScore: Math.min(
        100,
        Math.round(45 + 50 * (1 - Math.exp(-i / 30)) + Math.random() * 3)
      ),
    });
  }
  return data;
}

const TRAINING_DATA = generateTrainingData();

export function RLTrainingProgress() {
  const [activeChart, setActiveChart] = useState<
    "reward" | "loss" | "findings" | "compliance"
  >("reward");

  const chartTabs = [
    { id: "reward" as const, label: "Episode Reward" },
    { id: "loss" as const, label: "Policy/Value Loss" },
    { id: "findings" as const, label: "Findings Fixed" },
    { id: "compliance" as const, label: "Compliance Score" },
  ];

  const latestMetrics = TRAINING_DATA[TRAINING_DATA.length - 1];

  return (
    <div className="space-y-6">
      {/* Metrics Cards */}
      <div className="grid grid-cols-4 gap-4">
        <MetricCard
          label="Avg Reward"
          value={latestMetrics.reward.toFixed(1)}
          trend="+2.3"
          positive
        />
        <MetricCard
          label="Policy Loss"
          value={latestMetrics.policyLoss.toFixed(3)}
          trend="-0.12"
          positive
        />
        <MetricCard
          label="Findings Fixed"
          value={latestMetrics.findingsFixed.toString()}
          trend="+3"
          positive
        />
        <MetricCard
          label="Training Steps"
          value="50K"
          trend="100%"
          positive
        />
      </div>

      {/* Charts */}
      <div className="bg-sentinel-panel border border-sentinel-border rounded-xl p-6">
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-lg font-semibold text-white">
            RL Training Curves
          </h2>
          <div className="flex gap-1 bg-sentinel-bg rounded-lg p-1">
            {chartTabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveChart(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                  activeChart === tab.id
                    ? "bg-cyan-600 text-white"
                    : "text-gray-400 hover:text-gray-200"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ height: 350 }}>
          <ResponsiveContainer width="100%" height="100%">
            {activeChart === "reward" ? (
              <AreaChart data={TRAINING_DATA}>
                <defs>
                  <linearGradient id="rewardGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#1f2937"
                  vertical={false}
                />
                <XAxis
                  dataKey="step"
                  stroke="#4b5563"
                  fontSize={11}
                  tickFormatter={(v) => `${v / 1000}K`}
                />
                <YAxis stroke="#4b5563" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#111827",
                    border: "1px solid #1f2937",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="reward"
                  stroke="#06b6d4"
                  fill="url(#rewardGrad)"
                  strokeWidth={2}
                />
              </AreaChart>
            ) : activeChart === "loss" ? (
              <LineChart data={TRAINING_DATA}>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#1f2937"
                  vertical={false}
                />
                <XAxis
                  dataKey="step"
                  stroke="#4b5563"
                  fontSize={11}
                  tickFormatter={(v) => `${v / 1000}K`}
                />
                <YAxis stroke="#4b5563" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#111827",
                    border: "1px solid #1f2937",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="policyLoss"
                  stroke="#8b5cf6"
                  strokeWidth={2}
                  dot={false}
                  name="Policy Loss"
                />
                <Line
                  type="monotone"
                  dataKey="valueLoss"
                  stroke="#f59e0b"
                  strokeWidth={2}
                  dot={false}
                  name="Value Loss"
                />
                <Line
                  type="monotone"
                  dataKey="entropy"
                  stroke="#10b981"
                  strokeWidth={2}
                  dot={false}
                  name="Entropy"
                />
              </LineChart>
            ) : activeChart === "findings" ? (
              <AreaChart data={TRAINING_DATA}>
                <defs>
                  <linearGradient
                    id="findingsGrad"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#1f2937"
                  vertical={false}
                />
                <XAxis
                  dataKey="step"
                  stroke="#4b5563"
                  fontSize={11}
                  tickFormatter={(v) => `${v / 1000}K`}
                />
                <YAxis stroke="#4b5563" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#111827",
                    border: "1px solid #1f2937",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="findingsFixed"
                  stroke="#10b981"
                  fill="url(#findingsGrad)"
                  strokeWidth={2}
                  name="Findings Fixed"
                />
              </AreaChart>
            ) : (
              <AreaChart data={TRAINING_DATA}>
                <defs>
                  <linearGradient
                    id="complianceGrad"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#1f2937"
                  vertical={false}
                />
                <XAxis
                  dataKey="step"
                  stroke="#4b5563"
                  fontSize={11}
                  tickFormatter={(v) => `${v / 1000}K`}
                />
                <YAxis
                  stroke="#4b5563"
                  fontSize={11}
                  domain={[0, 100]}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#111827",
                    border: "1px solid #1f2937",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="complianceScore"
                  stroke="#8b5cf6"
                  fill="url(#complianceGrad)"
                  strokeWidth={2}
                  name="Compliance %"
                />
              </AreaChart>
            )}
          </ResponsiveContainer>
        </div>
      </div>

      {/* Agent Configuration */}
      <div className="bg-sentinel-panel border border-sentinel-border rounded-xl p-6">
        <h3 className="text-sm font-semibold text-white mb-3">
          PPO Hyperparameters
        </h3>
        <div className="grid grid-cols-4 gap-4 text-sm">
          <HyperParam label="Learning Rate" value="3e-4" />
          <HyperParam label="Gamma" value="0.99" />
          <HyperParam label="GAE Lambda" value="0.95" />
          <HyperParam label="Clip Range" value="0.2" />
          <HyperParam label="Batch Size" value="64" />
          <HyperParam label="N Steps" value="2048" />
          <HyperParam label="N Epochs" value="10" />
          <HyperParam label="Entropy Coef" value="0.01" />
        </div>
      </div>
    </div>
  );
}

function MetricCard({
  label,
  value,
  trend,
  positive,
}: {
  label: string;
  value: string;
  trend: string;
  positive: boolean;
}) {
  return (
    <div className="bg-sentinel-panel border border-sentinel-border rounded-xl p-4">
      <p className="text-sm text-gray-400 mb-1">{label}</p>
      <div className="flex items-end justify-between">
        <span className="text-2xl font-bold font-mono text-white">
          {value}
        </span>
        <span
          className={`text-xs font-medium ${
            positive ? "text-green-400" : "text-red-400"
          }`}
        >
          {trend}
        </span>
      </div>
    </div>
  );
}

function HyperParam({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <span className="text-gray-500 text-xs">{label}</span>
      <p className="text-white font-mono text-sm">{value}</p>
    </div>
  );
}
