import React from "react";

interface Finding {
  rule_id: string;
  title: string;
  severity: string;
  service: string;
  resource_id: string | null;
}

interface Props {
  findings: Finding[];
}

interface TimelineEvent {
  id: string;
  time: string;
  action: string;
  resource: string;
  status: "success" | "pending" | "failed";
  severity: string;
  rule_id: string;
}

export function RemediationTimeline({ findings }: Props) {
  // Generate timeline events from findings
  const events: TimelineEvent[] = findings.slice(0, 8).map((f, i) => ({
    id: `event-${i}`,
    time: getRelativeTime(i),
    action: getActionForRule(f.rule_id),
    resource: f.resource_id || f.service,
    status: i < 3 ? "success" : i < 5 ? "pending" : "failed",
    severity: f.severity,
    rule_id: f.rule_id,
  }));

  return (
    <div className="bg-sentinel-panel border border-sentinel-border rounded-xl p-6">
      <h2 className="text-lg font-semibold text-white mb-4">
        Remediation Timeline
      </h2>

      <div className="space-y-1">
        {events.map((event, i) => (
          <TimelineItem key={event.id} event={event} isLast={i === events.length - 1} />
        ))}
      </div>

      {findings.length > 8 && (
        <p className="text-center text-sm text-gray-500 mt-4">
          +{findings.length - 8} more findings
        </p>
      )}
    </div>
  );
}

function TimelineItem({
  event,
  isLast,
}: {
  event: TimelineEvent;
  isLast: boolean;
}) {
  const statusConfig = {
    success: {
      dot: "bg-green-400",
      line: "bg-green-400/30",
      badge: "bg-green-500/10 text-green-400 border-green-500/20",
      label: "Fixed",
    },
    pending: {
      dot: "bg-yellow-400 animate-pulse",
      line: "bg-yellow-400/30",
      badge: "bg-yellow-500/10 text-yellow-400 border-yellow-500/20",
      label: "Pending",
    },
    failed: {
      dot: "bg-red-400",
      line: "bg-red-400/30",
      badge: "bg-red-500/10 text-red-400 border-red-500/20",
      label: "Open",
    },
  };

  const config = statusConfig[event.status];

  const severityColor: Record<string, string> = {
    CRITICAL: "text-red-400",
    HIGH: "text-orange-400",
    MEDIUM: "text-yellow-400",
    LOW: "text-blue-400",
  };

  return (
    <div className="flex gap-4">
      {/* Timeline line + dot */}
      <div className="flex flex-col items-center">
        <div className={`w-3 h-3 rounded-full ${config.dot} shrink-0 mt-1.5`} />
        {!isLast && <div className={`w-0.5 flex-1 ${config.line} my-1`} />}
      </div>

      {/* Content */}
      <div className="flex-1 pb-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="text-sm font-mono text-cyan-400">
              {event.rule_id}
            </span>
            <span
              className={`px-2 py-0.5 text-xs font-medium rounded border ${config.badge}`}
            >
              {config.label}
            </span>
            <span
              className={`text-xs font-medium ${
                severityColor[event.severity] || "text-gray-400"
              }`}
            >
              {event.severity}
            </span>
          </div>
          <span className="text-xs text-gray-500">{event.time}</span>
        </div>
        <p className="text-sm text-gray-300 mt-1">{event.action}</p>
        <p className="text-xs text-gray-500 font-mono mt-0.5">
          {event.resource}
        </p>
      </div>
    </div>
  );
}

function getRelativeTime(index: number): string {
  const times = [
    "2 min ago",
    "5 min ago",
    "12 min ago",
    "pending",
    "pending",
    "queued",
    "queued",
    "queued",
  ];
  return times[index] || "queued";
}

function getActionForRule(ruleId: string): string {
  const actions: Record<string, string> = {
    "CIS-4.1": "Restrict SSH ingress on security group",
    "CIS-2.1.4": "Block all public access on S3 bucket",
    "CIS-RDS-1": "Disable public accessibility on RDS instance",
    "CIS-3.1": "Create multi-region CloudTrail trail",
    "CIS-1.2": "Enable MFA for IAM user",
    "CIS-2.1.3": "Enable default encryption on S3 bucket",
    "CIS-4.4": "Enable VPC flow logging",
    "CIS-EC2-2": "Enforce IMDSv2 on EC2 instance",
    "CIS-1.5": "Update IAM password policy",
    "CIS-KMS-1": "Enable automatic key rotation",
    "CIS-MON-1": "Set CloudWatch log retention to 90 days",
  };
  return actions[ruleId] || `Remediate finding ${ruleId}`;
}
