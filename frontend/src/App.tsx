import {
  useEffect,
  useState,
} from "react";

import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Siren,
  Network,
  Server,
  Bug,
  Radar,
  Fingerprint,
  BrainCircuit,
  Bell,
  FileDown,
  Users,
  ClipboardList,
  Shield,
  LogOut,
  RefreshCw,
  Menu,
  X,
  KeyRound,
} from "lucide-react";

import {
  clearSession,
  login,
  logout,
  object,
  records,
  setUnauthorizedHandler,
} from "./api";

import type { Identity, Obj } from "./api";
import { useResource } from "./hooks";

import {
  DataTable,
  JsonPanel,
  OperationForm,
  Panel,
  ResourceState,
  getOperation,
  resolveSchema,
} from "./components";

import type { Operation } from "./components";

import {
  pages,
  relatedResources,
  resourceId,
  rowOperations,
} from "./pages";

import type { Page } from "./pages";

import {
  Intelligence,
  Mitre,
  Overview,
  Reports,
} from "./analytics";

import "./styles.css";

const icons: Record<
  string,
  typeof LayoutDashboard
> = {
  overview: LayoutDashboard,
  events: Activity,
  alerts: ShieldAlert,
  incidents: Siren,
  network: Network,
  assets: Server,
  vulnerabilities: Bug,
  intelligence: Radar,
  mitre: Fingerprint,
  ml: BrainCircuit,
  notifications: Bell,
  reports: FileDown,
  users: Users,
  audit: ClipboardList,
};

function LoginScreen({
  onLogin,
  notice,
}: {
  onLogin: (user: Identity) => void;
  notice: string;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  return (
    <main className="login-page">
      <section className="login-intro">
        <div className="brand-large">
          <Shield size={44} />
          <span>SentinelSOC</span>
        </div>

        <h1>Security operations.<br />
          Intelligence in action.
        </h1>

        <p>
          Monitor security events, investigate threats
          and coordinate authorized incident response.
        </p>

        <div className="login-features">
          <span><Activity /> Threat detection</span>
          <span><BrainCircuit /> AI analysis</span>
          <span><ShieldAlert /> Incident response</span>
        </div>
      </section>

      <section className="login-card">
        <h2>Sign in</h2>

        <p className="muted">
          Use your SentinelSOC account.
        </p>

        {notice && (
          <div className="notice">{notice}</div>
        )}

        <form
          onSubmit={async (event) => {
            event.preventDefault();
            setBusy(true);
            setError("");

            try {
              const user = await login(
                username,
                password,
              );
              setPassword("");
              onLogin(user);
            } catch (error) {
              setPassword("");
              setError(
                error instanceof Error
                  ? error.message
                  : "Sign-in failed",
              );
            } finally {
              setBusy(false);
            }
          }}
        >
          <label className="field">
            Username
            <input
              autoComplete="username"
              value={username}
              required
              onChange={(event) =>
                setUsername(event.target.value)
              }
            />
          </label>

          <label className="field">
            Password
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              required
              onChange={(event) =>
                setPassword(event.target.value)
              }
            />
          </label>

          {error && (
            <div className="error" role="alert">
              {error}
            </div>
          )}

          <button
            className="primary full"
            disabled={busy}
          >
            {busy ? "Authenticating..." : "Sign in"}
          </button>
        </form>
      </section>
    </main>
  );
}

function RelatedPanel({
  title,
  path,
  revision,
  user,
  onAction,
}: {
  title: string;
  path: string;
  revision: number;
  user: Identity;
  onAction: (action: Operation) => void;
}) {
  const resource = useResource(
    path,
    revision,
  );

  const rows = records(resource.data) ?? [];
  const isActions = title === "Response actions";

  return (
    <Panel title={title}>
      <ResourceState resource={resource}>
        <DataTable data={resource.data} />

        {isActions && user.role === "admin" && (
          <div className="actions">
            {rows
              .filter(
                (row) =>
                  row.status === "requested" &&
                  String(row.requested_by) !==
                    user.user_id &&
                  (row.id ?? row.action_id) != null,
              )
              .map((row) => {
                const id = String(
                  row.id ?? row.action_id,
                );

                return (
                  <div className="action-row" key={id}>
                    <span>Action #{id}</span>

                    <button
                      className="primary"
                      onClick={() =>
                        onAction({
                          title: `Approve action #${id}`,
                          method: "POST",
                          template:
                            "/api/v1/soar/actions/{action_id}/approve",
                          params: { action_id: id },
                        })
                      }
                    >
                      Approve
                    </button>

                    <button
                      className="danger-button"
                      onClick={() =>
                        onAction({
                          title: `Reject action #${id}`,
                          method: "POST",
                          template:
                            "/api/v1/soar/actions/{action_id}/reject",
                          params: { action_id: id },
                        })
                      }
                    >
                      Reject
                    </button>
                  </div>
                );
              })}
          </div>
        )}
      </ResourceState>
    </Panel>
  );
}

function CollectionPage({
  page,
  user,
  contract,
  revision,
  onAction,
}: {
  page: Page;
  user: Identity;
  contract: unknown;
  revision: number;
  onAction: (action: Operation) => void;
}) {
  const [selected, setSelected] =
    useState<Obj | null>(null);

  const [offset, setOffset] = useState(0);

  const initialPath = page.path ?? "";
  const operation = getOperation(
    contract,
    initialPath,
    "GET",
  );

  const parameters = Array.isArray(
    operation.parameters,
  )
    ? operation.parameters.map(object)
    : [];

  const limitParam = parameters.find(
    (param) =>
      param.in === "query" &&
      param.name === "limit",
  );

  const offsetParam = parameters.find(
    (param) =>
      param.in === "query" &&
      param.name === "offset",
  );

  const limitSchema = resolveSchema(
    contract,
    limitParam?.schema,
  );

  const limit = Math.max(
    Number(limitSchema.minimum ?? 1),
    Math.min(
      50,
      Number(limitSchema.maximum ?? 50),
    ),
  );

  const paginated =
    Boolean(limitParam && offsetParam);

  const query = new URLSearchParams();

  if (paginated) {
    query.set("limit", String(limit));
    query.set("offset", String(offset));
  }

  const networkFilter =
    page.id === "network" &&
    parameters.some(
      (param) =>
        param.name === "event_type" &&
        param.in === "query",
    );

  if (networkFilter) {
    query.set("event_type", "network_alert");
  }

  const path = query.size
    ? `${initialPath}?${query.toString()}`
    : initialPath;

  const resource = useResource(path, revision);

  const rows = records(resource.data);

  const shown =
    page.id === "network" && rows
      ? rows.filter(
          (item) =>
            item.event_type === "network_alert",
        )
      : rows;

  const activeRow = selected
    ? (rows ?? []).find(
        (row) =>
          resourceId(page.id, row) ===
          resourceId(page.id, selected),
      ) ?? selected
    : null;

  const canWrite =
    user.role === "admin" ||
    user.role === "analyst";

  return (
    <>
      <div className="page-actions">
        {page.id === "incidents" && canWrite && (
          <button
            className="primary"
            onClick={() =>
              onAction({
                title: "Synchronize security incidents",
                method: "POST",
                template:
                  "/api/v1/soar/incidents/sync",
                initial: { hours: 24 },
              })
            }
          >
            Sync incidents
          </button>
        )}

        {page.id === "users" &&
          user.role === "admin" && (
            <button
              className="primary"
              onClick={() =>
                onAction({
                  title: "Create user account",
                  method: "POST",
                  template: "/api/v1/users",
                })
              }
            >
              Create user
            </button>
          )}
      </div>

      {page.id === "ml" && (
        <RelatedPanel
          title="Machine learning summary"
          path="/api/v1/ml/summary"
          revision={revision}
          user={user}
          onAction={onAction}
        />
      )}

      {page.id === "network" && (
        <p className="muted">
          Network alert events
          {networkFilter
            ? " from the API filter."
            : " within the loaded event records."}
        </p>
      )}

      <Panel title={page.title}>
        <ResourceState resource={resource}>
          <DataTable
            data={shown ?? resource.data}
            preferred={page.columns}
            onSelect={setSelected}
          />

          {paginated && (
            <div className="pagination">
              <button
                disabled={offset === 0}
                onClick={() => {
                  setSelected(null);
                  setOffset(
                    Math.max(0, offset - limit),
                  );
                }}
              >
                Previous
              </button>

              <span className="muted">
                Offset {offset}
              </span>

              <button
                disabled={
                  (rows?.length ?? 0) < limit
                }
                onClick={() => {
                  setSelected(null);
                  setOffset(offset + limit);
                }}
              >
                Next
              </button>
            </div>
          )}
        </ResourceState>
      </Panel>

      {activeRow && (
        <>
          <Panel title="Selected record">
            <button
              className="secondary small"
              onClick={() => setSelected(null)}
            >
              Close details
            </button>

            <JsonPanel data={activeRow} />

            <div className="actions">
              {rowOperations(
                page.id,
                activeRow,
                user.role,
              ).map((action) => (
                <button
                  key={action.template}
                  onClick={() => onAction(action)}
                >
                  {action.title}
                </button>
              ))}
            </div>

            {page.id === "incidents" && (
              <p className="muted">
                Response approval is recorded here.
                Actual network containment and recovery
                remain restricted to the authorized
                local laboratory CLI.
              </p>
            )}
          </Panel>

          {relatedResources(
            page.id,
            activeRow,
          ).map((related) => (
            <RelatedPanel
              key={related.path}
              title={related.title}
              path={related.path}
              revision={revision}
              user={user}
              onAction={onAction}
            />
          ))}
        </>
      )}
    </>
  );
}

function Dashboard({
  user,
  onLogout,
}: {
  user: Identity;
  onLogout: (notice?: string) => void;
}) {
  const [pageId, setPageId] =
    useState("overview");

  const [revision, setRevision] = useState(0);
  const [action, setAction] =
    useState<Operation | null>(null);

  const [notice, setNotice] = useState("");
  const [sidebarOpen, setSidebarOpen] =
    useState(false);

  const contract = useResource(
    "/openapi.json",
    revision,
  );

  const permittedPages = pages.filter(
    (page) =>
      !page.adminOnly || user.role === "admin",
  );

  const page =
    permittedPages.find(
      (item) => item.id === pageId,
    ) ?? permittedPages[0];

  function selectPage(id: string) {
    setPageId(id);
    setNotice("");
    setSidebarOpen(false);
  }

  function refresh() {
    setRevision((previous) => previous + 1);
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${
        sidebarOpen ? "sidebar-open" : ""
      }`}>
        <div className="brand">
          <Shield size={28} />
          <div>
            <strong>SentinelSOC</strong>
            <small>Security Operations</small>
          </div>
        </div>

        <nav aria-label="Dashboard navigation">
          {permittedPages.map((item) => {
            const Icon = icons[item.id];

            return (
              <button
                key={item.id}
                className={`nav-item ${
                  page.id === item.id
                    ? "nav-active"
                    : ""
                }`}
                onClick={() =>
                  selectPage(item.id)
                }
              >
                {Icon && <Icon size={18} />}
                {item.title}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <span className="status-dot online" />
          Local development
        </div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <button
            className="mobile-menu"
            aria-label="Toggle navigation"
            onClick={() =>
              setSidebarOpen(!sidebarOpen)
            }
          >
            {sidebarOpen ? <X /> : <Menu />}
          </button>

          <div>
            <span className="muted">
              Security Operations Center
            </span>
            <h1>{page.title}</h1>
          </div>

          <div className="topbar-actions">
            <button onClick={refresh}
                    title="Refresh data">
              <RefreshCw size={17} />
              <span>Refresh</span>
            </button>

            <div className="profile">
              <strong>{user.username}</strong>
              <small>{user.role}</small>
            </div>

            <button
              title="Change password"
              aria-label="Change password"
              onClick={() =>
                setAction({
                  title: "Change password",
                  method: "POST",
                  template:
                    "/api/v1/auth/password/change",
                })
              }
            >
              <KeyRound size={18} />
            </button>

            <button
              title="Sign out"
              aria-label="Sign out"
              onClick={async () => {
                try {
                  await logout();
                  onLogout("Signed out successfully.");
                } catch {
                  onLogout(
                    "Local session cleared. Server logout could not be confirmed.",
                  );
                }
              }}
            >
              <LogOut size={18} />
            </button>
          </div>
        </header>

        <div className="content">
          {notice && (
            <div className="notice" role="status">
              {notice}
            </div>
          )}

          {contract.error && (
            <div className="error">
              API contract unavailable.
              Operation forms may be disabled.
            </div>
          )}

          {page.id === "overview" ? (
            <Overview revision={revision} />
          ) : page.id === "intelligence" ? (
            <Intelligence revision={revision} />
          ) : page.id === "mitre" ? (
            <Mitre revision={revision} />
          ) : page.id === "reports" ? (
            <Reports revision={revision} />
          ) : (
            <CollectionPage
              key={page.id}
              page={page}
              user={user}
              contract={contract.data}
              revision={revision}
              onAction={setAction}
            />
          )}
        </div>
      </main>

      {action && (
        <OperationForm
          key={`${action.template}:${action.method}:${
            JSON.stringify(action.params ?? {})
          }`}
          contract={contract.data}
          action={action}
          onClose={() => setAction(null)}
          onSuccess={() => {
            if (
              action.template ===
              "/api/v1/auth/password/change"
            ) {
              clearSession();
              onLogout(
                "Password changed. Please sign in again.",
              );
              return;
            }

            setNotice(
              `${action.title} completed successfully.`,
            );
            setAction(null);
            refresh();
          }}
        />
      )}
    </div>
  );
}

export default function App() {
  const [user, setUser] =
    useState<Identity | null>(null);

  const [notice, setNotice] = useState("");

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setNotice(
        "Your session expired. Please sign in again.",
      );
    });

    return () => {
      setUnauthorizedHandler(() => {});
    };
  }, []);

  return user ? (
    <Dashboard
      user={user}
      onLogout={(message) => {
        clearSession();
        setUser(null);
        setNotice(message ?? "");
      }}
    />
  ) : (
    <LoginScreen
      notice={notice}
      onLogin={(identity) => {
        setNotice("");
        setUser(identity);
      }}
    />
  );
}
