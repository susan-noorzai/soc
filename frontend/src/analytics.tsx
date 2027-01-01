import { useState } from "react";

import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  ShieldAlert,
} from "lucide-react";

import {
  DataTable,
  JsonPanel,
  Panel,
  ResourceState,
} from "./components";

import {
  object,
  records,
  redact,
} from "./api";

import { useResource } from "./hooks";
import type { Resource } from "./hooks";

function count(resource: Resource): string {
  if (resource.loading) return "…";
  if (resource.error) return "—";

  const total = object(resource.data).total;

  if (typeof total === "number") {
    return String(total);
  }

  const rows = records(resource.data);

  return rows === null
    ? "—"
    : String(rows.length);
}

export function Overview({
  revision,
}: {
  revision: number;
}) {
  const health = useResource("/health", revision);
  const events = useResource(
    "/api/v1/events",
    revision,
  );
  const alerts = useResource(
    "/api/v1/alerts",
    revision,
  );
  const incidents = useResource(
    "/api/v1/soar/incidents",
    revision,
  );
  const assessments = useResource(
    "/api/v1/ml/assessments",
    revision,
  );
  const statistics = useResource(
    "/api/v1/alerts/statistics",
    revision,
  );

  const alertRows = records(alerts.data) ?? [];
  const eventRows = records(events.data) ?? [];

  const severity = [
    "critical",
    "high",
    "medium",
    "low",
    "info",
  ].map((name) => ({
    name,
    count: alertRows.filter(
      (row) => row.severity === name,
    ).length,
  }));

  const severityMax = Math.max(
    1,
    ...severity.map((item) => item.count),
  );

  const activity = Array.from(
    { length: 7 },
    (_, index) => {
      const date = new Date();

      date.setUTCDate(
        date.getUTCDate() - (6 - index),
      );

      const key = date.toISOString().slice(0, 10);

      return {
        key,
        label: key.slice(5),
        count: eventRows.filter((row) =>
          String(row.timestamp ?? "").startsWith(key),
        ).length,
      };
    },
  );

  const activityMax = Math.max(
    1,
    ...activity.map((item) => item.count),
  );

  const cards = [
    {
      title: "Security events",
      resource: events,
      icon: Activity,
      color: "blue",
    },
    {
      title: "Security alerts",
      resource: alerts,
      icon: AlertTriangle,
      color: "orange",
    },
    {
      title: "Incidents",
      resource: incidents,
      icon: ShieldAlert,
      color: "red",
    },
    {
      title: "ML assessments",
      resource: assessments,
      icon: BrainCircuit,
      color: "purple",
    },
  ];

  return (
    <>
      <div className="health-strip">
        <span
          className={`status-dot ${
            health.error ? "offline" : "online"
          }`}
        />
        {health.loading
          ? "Checking API..."
          : health.error
            ? "API unavailable"
            : "Backend responding"}
        <span className="muted">
          Local SentinelSOC environment
        </span>
      </div>

      <div className="metrics">
        {cards.map((card) => {
          const Icon = card.icon;

          return (
            <div className="metric" key={card.title}>
              <Icon
                className={`metric-icon ${card.color}`}
                size={22}
              />
              <span>{card.title}</span>
              <strong>{count(card.resource)}</strong>
              <small>
                {card.resource.error ||
                  (
                    typeof object(card.resource.data)
                      .total === "number"
                      ? "API reported total"
                      : "Loaded records"
                  )}
              </small>
            </div>
          );
        })}
      </div>

      <div className="two-columns">
        <Panel title="Security alert severity">
          <ResourceState resource={alerts}>
            <p className="muted">
              Distribution of loaded alerts
            </p>

            {severity.map((item) => (
              <div className="severity-row"
                   key={item.name}>
                <span>{item.name}</span>

                <div className="bar-track">
                  <div
                    className={`bar ${item.name}`}
                    style={{
                      width:
                        `${item.count /
                          severityMax * 100}%`,
                    }}
                  />
                </div>

                <strong>{item.count}</strong>
              </div>
            ))}
          </ResourceState>
        </Panel>

        <Panel title="Security activity">
          <ResourceState resource={events}>
            <p className="muted">
              Loaded events by UTC date
            </p>

            <div className="activity-chart">
              {activity.map((day) => (
                <div
                  className="chart-column"
                  key={day.key}
                >
                  <span>{day.count}</span>
                  <div
                    className="chart-bar"
                    style={{
                      height:
                        `${day.count /
                          activityMax * 135}px`,
                    }}
                  />
                  <small>{day.label}</small>
                </div>
              ))}
            </div>
          </ResourceState>
        </Panel>
      </div>

      <Panel title="Alert statistics">
        <ResourceState resource={statistics}>
          <JsonPanel data={statistics.data} />
        </ResourceState>
      </Panel>

      <Panel title="Recent security alerts">
        <ResourceState resource={alerts}>
          <DataTable
            data={alertRows.slice(0, 8)}
            preferred={[
              "hostname", "rule_id", "severity",
              "risk_score", "status", "created_at",
            ]}
          />
        </ResourceState>
      </Panel>
    </>
  );
}

export function Intelligence({
  revision,
}: {
  revision: number;
}) {
  const [ip, setIp] = useState("");
  const [submitted, setSubmitted] = useState("");

  const result = useResource(
    submitted
      ? `/api/v1/threat-intel/ip/${
          encodeURIComponent(submitted)
        }`
      : null,
    revision,
  );

  return (
    <Panel title="IP reputation lookup">
      <p className="muted">
        Query SentinelSOC's existing local
        threat intelligence records.
      </p>

      <form
        className="inline-form"
        onSubmit={(event) => {
          event.preventDefault();
          setSubmitted(ip.trim());
        }}
      >
        <input
          aria-label="IP address"
          placeholder="Enter IPv4 or IPv6 address"
          value={ip}
          required
          onChange={(event) =>
            setIp(event.target.value)
          }
        />
        <button className="primary">Lookup</button>
      </form>

      {submitted && (
        <ResourceState resource={result}>
          <JsonPanel data={result.data} />
        </ResourceState>
      )}
    </Panel>
  );
}

export function Mitre({
  revision,
}: {
  revision: number;
}) {
  const events = useResource(
    "/api/v1/events",
    revision,
  );

  const alerts = useResource(
    "/api/v1/alerts",
    revision,
  );

  type TechniqueRow = {
    technique: string;
    name: string;
    tactic: string;
    event_records: number;
    alert_records: number;
  };

  const counts = new Map<string, TechniqueRow>();

  const sources = [
    ["event_records", records(events.data) ?? []],
    ["alert_records", records(alerts.data) ?? []],
  ] as const;

  for (const [source, items] of sources) {
    for (const record of items) {
      if (!Array.isArray(record.mitre_techniques)) {
        continue;
      }

      const seen = new Set<string>();

      for (const technique of record.mitre_techniques) {
        const details = object(technique);

        const id =
          typeof technique === "string"
            ? technique.trim()
            : String(
                details.technique_id ??
                details.id ??
                details.name ??
                "",
              ).trim();

        if (!id || seen.has(id)) {
          continue;
        }

        seen.add(id);

        const row = counts.get(id) ?? {
          technique: id,
          name: "",
          tactic: "",
          event_records: 0,
          alert_records: 0,
        };

        if (typeof details.name === "string") {
          row.name = details.name;
        }

        if (typeof details.tactic === "string") {
          row.tactic = details.tactic;
        }

        row[source] += 1;
        counts.set(id, row);
      }
    }
  }

  const techniques = Array.from(counts.values())
    .sort(
      (a, b) =>
        b.alert_records - a.alert_records ||
        b.event_records - a.event_records ||
        a.technique.localeCompare(b.technique),
    );

  return (
    <Panel title="Observed MITRE ATT&CK techniques">
      <p className="muted">
        Technique references from loaded security events
        and correlated alerts. Record counts do not
        represent unique attacks.
      </p>

      <ResourceState resource={events}>
        <ResourceState resource={alerts}>
          <DataTable
            data={techniques}
            preferred={[
              "technique",
              "name",
              "tactic",
              "event_records",
              "alert_records",
            ]}
          />
        </ResourceState>
      </ResourceState>
    </Panel>
  );
}

export function Reports({
  revision,
}: {
  revision: number;
}) {
  const alerts = useResource(
    "/api/v1/alerts",
    revision,
  );
  const incidents = useResource(
    "/api/v1/soar/incidents",
    revision,
  );

  const report = {
    generated_at: new Date().toISOString(),
    scope: "Loaded API records, not a full database export",
    alerts: redact(alerts.data),
    incidents: redact(incidents.data),
  };

  function download() {
    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      { type: "application/json" },
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download =
      `sentinelsoc-report-${
        new Date().toISOString().slice(0, 10)
      }.json`;

    link.click();

    setTimeout(
      () => URL.revokeObjectURL(url),
      1000,
    );
  }

  return (
    <Panel title="Security operations report">
      <p className="muted">
        Export loaded alert and incident records.
        Keep downloaded security reports private.
      </p>

      <p>Alerts: {count(alerts)}</p>
      <p>Incidents: {count(incidents)}</p>

      {alerts.error && (
        <p className="error">{alerts.error}</p>
      )}

      {incidents.error && (
        <p className="error">{incidents.error}</p>
      )}

      <button
        className="primary"
        disabled={
          alerts.loading ||
          incidents.loading ||
          Boolean(alerts.error || incidents.error)
        }
        onClick={download}
      >
        Export JSON report
      </button>
    </Panel>
  );
}
