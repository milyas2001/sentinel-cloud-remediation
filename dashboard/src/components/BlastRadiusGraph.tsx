import React, { useEffect, useRef, useState } from "react";
import * as d3 from "d3";

interface GraphNode {
  id: string;
  service: string;
  type: string;
  isCritical: boolean;
  impactScore: number;
}

interface GraphLink {
  source: string;
  target: string;
  relationship: string;
}

const DEMO_NODES: GraphNode[] = [
  { id: "vpc-main", service: "VPC", type: "vpc", isCritical: true, impactScore: 0.9 },
  { id: "sg-web", service: "EC2", type: "security_group", isCritical: false, impactScore: 0.7 },
  { id: "sg-db", service: "EC2", type: "security_group", isCritical: false, impactScore: 0.8 },
  { id: "i-web-1", service: "EC2", type: "instance", isCritical: true, impactScore: 0.6 },
  { id: "i-web-2", service: "EC2", type: "instance", isCritical: true, impactScore: 0.6 },
  { id: "alb-main", service: "ELB", type: "load_balancer", isCritical: true, impactScore: 0.95 },
  { id: "rds-prod", service: "RDS", type: "database", isCritical: true, impactScore: 0.85 },
  { id: "s3-logs", service: "S3", type: "bucket", isCritical: false, impactScore: 0.3 },
  { id: "s3-data", service: "S3", type: "bucket", isCritical: false, impactScore: 0.5 },
  { id: "lambda-proc", service: "Lambda", type: "function", isCritical: false, impactScore: 0.4 },
  { id: "role-web", service: "IAM", type: "role", isCritical: false, impactScore: 0.6 },
  { id: "role-lambda", service: "IAM", type: "role", isCritical: false, impactScore: 0.5 },
  { id: "kms-key", service: "KMS", type: "key", isCritical: false, impactScore: 0.7 },
  { id: "trail-main", service: "CloudTrail", type: "trail", isCritical: false, impactScore: 0.4 },
];

const DEMO_LINKS: GraphLink[] = [
  { source: "i-web-1", target: "sg-web", relationship: "uses" },
  { source: "i-web-2", target: "sg-web", relationship: "uses" },
  { source: "rds-prod", target: "sg-db", relationship: "uses" },
  { source: "sg-web", target: "vpc-main", relationship: "belongs_to" },
  { source: "sg-db", target: "vpc-main", relationship: "belongs_to" },
  { source: "alb-main", target: "i-web-1", relationship: "routes_to" },
  { source: "alb-main", target: "i-web-2", relationship: "routes_to" },
  { source: "alb-main", target: "sg-web", relationship: "uses" },
  { source: "alb-main", target: "vpc-main", relationship: "deployed_in" },
  { source: "i-web-1", target: "role-web", relationship: "assumes_role" },
  { source: "lambda-proc", target: "role-lambda", relationship: "assumes_role" },
  { source: "lambda-proc", target: "s3-data", relationship: "reads" },
  { source: "i-web-1", target: "rds-prod", relationship: "connects_to" },
  { source: "i-web-2", target: "rds-prod", relationship: "connects_to" },
  { source: "trail-main", target: "s3-logs", relationship: "writes_to" },
  { source: "rds-prod", target: "kms-key", relationship: "encrypted_by" },
  { source: "s3-data", target: "kms-key", relationship: "encrypted_by" },
];

export function BlastRadiusGraph() {
  const svgRef = useRef<SVGSVGElement>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  useEffect(() => {
    if (!svgRef.current) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll("*").remove();

    const width = svgRef.current.clientWidth;
    const height = 500;

    const serviceColors: Record<string, string> = {
      VPC: "#8b5cf6",
      EC2: "#06b6d4",
      ELB: "#f59e0b",
      RDS: "#10b981",
      S3: "#3b82f6",
      Lambda: "#f97316",
      IAM: "#ef4444",
      KMS: "#ec4899",
      CloudTrail: "#6366f1",
    };

    // Create force simulation
    const simulation = d3
      .forceSimulation(DEMO_NODES as any)
      .force(
        "link",
        d3
          .forceLink(DEMO_LINKS as any)
          .id((d: any) => d.id)
          .distance(80)
      )
      .force("charge", d3.forceManyBody().strength(-300))
      .force("center", d3.forceCenter(width / 2, height / 2))
      .force("collision", d3.forceCollide().radius(30));

    // Arrow marker
    svg
      .append("defs")
      .append("marker")
      .attr("id", "arrowhead")
      .attr("viewBox", "0 -5 10 10")
      .attr("refX", 25)
      .attr("refY", 0)
      .attr("markerWidth", 6)
      .attr("markerHeight", 6)
      .attr("orient", "auto")
      .append("path")
      .attr("d", "M0,-5L10,0L0,5")
      .attr("fill", "#374151");

    // Links
    const link = svg
      .append("g")
      .selectAll("line")
      .data(DEMO_LINKS)
      .join("line")
      .attr("stroke", "#374151")
      .attr("stroke-width", 1.5)
      .attr("marker-end", "url(#arrowhead)")
      .attr("opacity", 0.6);

    // Nodes
    const node = svg
      .append("g")
      .selectAll("g")
      .data(DEMO_NODES)
      .join("g")
      .attr("cursor", "pointer")
      .call(
        d3
          .drag<SVGGElement, GraphNode>()
          .on("start", (event, d: any) => {
            if (!event.active) simulation.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
          })
          .on("drag", (event, d: any) => {
            d.fx = event.x;
            d.fy = event.y;
          })
          .on("end", (event, d: any) => {
            if (!event.active) simulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
          }) as any
      );

    // Node circles
    node
      .append("circle")
      .attr("r", (d) => (d.isCritical ? 18 : 14))
      .attr("fill", (d) => serviceColors[d.service] || "#6b7280")
      .attr("stroke", (d) => (d.isCritical ? "#fff" : "transparent"))
      .attr("stroke-width", 2)
      .attr("opacity", 0.9)
      .on("click", (_, d) => setSelectedNode(d));

    // Impact glow for high-impact nodes
    node
      .filter((d) => d.impactScore > 0.7)
      .append("circle")
      .attr("r", 24)
      .attr("fill", "none")
      .attr("stroke", (d) => serviceColors[d.service] || "#6b7280")
      .attr("stroke-width", 1)
      .attr("opacity", 0.3)
      .attr("stroke-dasharray", "4 2");

    // Node labels
    node
      .append("text")
      .text((d) => d.id.split("-").slice(-1)[0])
      .attr("text-anchor", "middle")
      .attr("dy", 30)
      .attr("fill", "#9ca3af")
      .attr("font-size", "10px")
      .attr("font-family", "JetBrains Mono, monospace");

    // Simulation tick
    simulation.on("tick", () => {
      link
        .attr("x1", (d: any) => d.source.x)
        .attr("y1", (d: any) => d.source.y)
        .attr("x2", (d: any) => d.target.x)
        .attr("y2", (d: any) => d.target.y);

      node.attr("transform", (d: any) => `translate(${d.x},${d.y})`);
    });

    return () => {
      simulation.stop();
    };
  }, []);

  return (
    <div className="bg-sentinel-panel border border-sentinel-border rounded-xl p-6">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h2 className="text-lg font-semibold text-white">
            Blast Radius -- Resource Dependency Graph
          </h2>
          <p className="text-sm text-gray-500 mt-1">
            Drag nodes to explore. Glowing borders indicate critical resources.
          </p>
        </div>

        {/* Legend */}
        <div className="flex gap-3 text-xs">
          {[
            { label: "VPC", color: "#8b5cf6" },
            { label: "EC2", color: "#06b6d4" },
            { label: "ELB", color: "#f59e0b" },
            { label: "RDS", color: "#10b981" },
            { label: "S3", color: "#3b82f6" },
            { label: "IAM", color: "#ef4444" },
          ].map(({ label, color }) => (
            <div key={label} className="flex items-center gap-1">
              <span
                className="w-2.5 h-2.5 rounded-full"
                style={{ backgroundColor: color }}
              />
              <span className="text-gray-400">{label}</span>
            </div>
          ))}
        </div>
      </div>

      <svg
        ref={svgRef}
        className="w-full border border-sentinel-border/50 rounded-lg bg-[#0d1117]"
        style={{ height: 500 }}
      />

      {/* Selected node info */}
      {selectedNode && (
        <div className="mt-4 p-4 bg-sentinel-bg rounded-lg border border-sentinel-border">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white font-mono">
                {selectedNode.id}
              </h3>
              <p className="text-xs text-gray-400">
                {selectedNode.service} / {selectedNode.type}
              </p>
            </div>
            <div className="text-right">
              <p className="text-sm font-mono">
                Impact:{" "}
                <span
                  className={
                    selectedNode.impactScore > 0.7
                      ? "text-red-400"
                      : selectedNode.impactScore > 0.4
                      ? "text-yellow-400"
                      : "text-green-400"
                  }
                >
                  {(selectedNode.impactScore * 100).toFixed(0)}%
                </span>
              </p>
              {selectedNode.isCritical && (
                <span className="text-xs text-red-400 font-medium">
                  CRITICAL
                </span>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
