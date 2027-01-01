import type { Obj } from "./api";
import type { Operation } from "./components";

export type Page = {
  id: string;
  title: string;
  path?: string;
  columns: string[];
  adminOnly?: boolean;
};

export const pages: Page[] = [
  {
    id: "overview",
    title: "SOC Overview",
    columns: [],
  },
  {
    id: "events",
    title: "Security Events",
    path: "/api/v1/events",
    columns: [
      "timestamp", "hostname", "event_type",
      "severity", "source_ip", "username",
    ],
  },
  {
    id: "alerts",
    title: "Security Alerts",
    path: "/api/v1/alerts",
    columns: [
      "alert_id", "rule_id", "hostname",
      "severity", "risk_score", "status",
      "created_at",
    ],
  },
  {
    id: "incidents",
    title: "Incident Response",
    path: "/api/v1/soar/incidents",
    columns: [
      "id", "title", "hostname",
      "severity", "risk_score", "status",
      "created_at",
    ],
  },
  {
    id: "network",
    title: "Network Security",
    path: "/api/v1/events",
    columns: [
      "timestamp", "hostname", "source_ip",
      "destination_ip", "severity", "message",
    ],
  },
  {
    id: "assets",
    title: "Endpoint Assets",
    path: "/api/v1/vulnerabilities/assets",
    columns: [
      "id", "hostname", "operating_system",
      "criticality", "inventory_at",
    ],
  },
  {
    id: "vulnerabilities",
    title: "Vulnerabilities",
    path: "/api/v1/vulnerabilities/findings",
    columns: [
      "id", "advisory_id", "package_name",
      "observed_version", "severity",
      "risk_score", "status",
    ],
  },
  {
    id: "intelligence",
    title: "Threat Intelligence",
    columns: [],
  },
  {
    id: "mitre",
    title: "MITRE ATT&CK",
    columns: [],
  },
  {
    id: "ml",
    title: "AI & Machine Learning",
    path: "/api/v1/ml/assessments",
    columns: [
      "id", "hostname", "window_start",
      "is_anomaly", "risk_score",
      "prediction", "model_id",
    ],
  },
  {
    id: "notifications",
    title: "Notifications",
    path: "/api/v1/soar/notifications",
    columns: [
      "id", "incident_id", "message",
      "status", "created_at",
    ],
  },
  {
    id: "reports",
    title: "Security Reports",
    columns: [],
  },
  {
    id: "users",
    title: "User Administration",
    path: "/api/v1/users",
    columns: [
      "username", "email", "role",
      "is_active", "last_login_at",
    ],
    adminOnly: true,
  },
  {
    id: "audit",
    title: "Security Audit",
    path: "/api/v1/audit",
    columns: [
      "occurred_at", "action", "outcome",
      "actor_id", "source_ip",
      "reason_code",
    ],
    adminOnly: true,
  },
];

export function resourceId(
  page: string,
  row: Obj,
): string {
  const keys: Record<string, string[]> = {
    alerts: ["alert_id", "id"],
    events: ["event_id", "id"],
    network: ["event_id", "id"],
    incidents: ["id", "incident_id"],
    assets: ["asset_id", "id"],
    vulnerabilities: ["finding_id", "id"],
    ml: ["assessment_id", "id"],
    users: ["user_id", "id"],
  };

  for (const key of keys[page] ?? ["id"]) {
    if (row[key] !== undefined &&
        row[key] !== null) {
      return String(row[key]);
    }
  }

  return "";
}

export function rowOperations(
  page: string,
  row: Obj,
  role: string,
): Operation[] {
  const id = resourceId(page, row);

  if (!id) return [];

  const canWrite =
    role === "admin" || role === "analyst";

  if (page === "alerts" && canWrite) {
    return [
      {
        title: "Update alert status",
        method: "PATCH",
        template:
          "/api/v1/alerts/{alert_id}/status",
        params: { alert_id: id },
      },
      {
        title: "Assign alert",
        method: "PATCH",
        template:
          "/api/v1/alerts/{alert_id}/assignment",
        params: { alert_id: id },
      },
      {
        title: "Add investigation note",
        method: "POST",
        template:
          "/api/v1/alerts/{alert_id}/notes",
        params: { alert_id: id },
      },
      {
        title: "Create incident from alert",
        method: "POST",
        template:
          "/api/v1/soar/incidents/from-alert",
        initial: { alert_id: id },
      },
    ];
  }

  if (page === "incidents" && canWrite) {
    return [
      {
        title: "Add incident note",
        method: "POST",
        template:
          "/api/v1/soar/incidents/{incident_id}/notes",
        params: { incident_id: id },
      },
      {
        title: "Update incident status",
        method: "POST",
        template:
          "/api/v1/soar/incidents/{incident_id}/status",
        params: { incident_id: id },
      },
      {
        title: "Request response playbook",
        method: "POST",
        template:
          "/api/v1/soar/incidents/{incident_id}/actions",
        params: { incident_id: id },
      },
    ];
  }

  if (page === "vulnerabilities" && canWrite) {
    return [
      {
        title: "Start remediation",
        method: "POST",
        template:
          "/api/v1/vulnerabilities/findings/{finding_id}/remediation",
        params: { finding_id: id },
      },
    ];
  }

  if (page === "users" && role === "admin") {
    return [
      {
        title: "Update role",
        method: "PATCH",
        template:
          "/api/v1/users/{user_id}/role",
        params: { user_id: id },
      },
      {
        title: "Update account status",
        method: "PATCH",
        template:
          "/api/v1/users/{user_id}/status",
        params: { user_id: id },
      },
      {
        title: "Reset password",
        method: "POST",
        template:
          "/api/v1/users/{user_id}/password/reset",
        params: { user_id: id },
      },
    ];
  }

  return [];
}

export function relatedResources(
  page: string,
  row: Obj,
): { title: string; path: string }[] {
  const id = encodeURIComponent(
    resourceId(page, row),
  );

  if (!id) return [];

  const prefix = "/api/v1";

  const resources: Record<
    string,
    { title: string; path: string }[]
  > = {
    alerts: [
      {
        title: "Alert workflow",
        path: `${prefix}/alerts/${id}/workflow`,
      },
      {
        title: "Activity history",
        path: `${prefix}/alerts/${id}/history`,
      },
    ],
    events: [
      {
        title: "Threat intelligence enrichment",
        path:
          `${prefix}/threat-intel/events/${id}/enrichment`,
      },
    ],
    network: [
      {
        title: "Threat intelligence enrichment",
        path:
          `${prefix}/threat-intel/events/${id}/enrichment`,
      },
    ],
    incidents: [
      {
        title: "Response actions",
        path:
          `${prefix}/soar/incidents/${id}/actions`,
      },
      {
        title: "Incident history",
        path:
          `${prefix}/soar/incidents/${id}/history`,
      },
      {
        title: "Available playbooks",
        path: `${prefix}/soar/playbooks`,
      },
    ],
    assets: [
      {
        title: "Installed software",
        path:
          `${prefix}/vulnerabilities/assets/${id}/software`,
      },
    ],
    vulnerabilities: [
      {
        title: "Remediation history",
        path:
          `${prefix}/vulnerabilities/findings/${id}/history`,
      },
    ],
    ml: [
      {
        title: "Assessment details",
        path: `${prefix}/ml/assessments/${id}`,
      },
    ],
  };

  return resources[page] ?? [];
}
