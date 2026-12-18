import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpRight,
  Bug,
  Check,
  CheckCircle2,
  ChevronRight,
  CircleDot,
  Clock3,
  ExternalLink,
  FileText,
  Fingerprint,
  LayoutDashboard,
  LockKeyhole,
  PackageCheck,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
  Workflow,
  X,
} from "lucide-react";

type View = "Overview" | "Alerts" | "Vulnerabilities" | "Cases" | "Playbooks" | "Approvals" | "Users";
type UserRole = "admin" | "analyst" | "viewer";
type UserAccount = {
  id: number;
  username: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login_at: string;
};
type AuthUser = Pick<UserAccount, "id" | "username" | "role" | "is_active">;
type AuthResponse = { access_token: string; user: AuthUser };
type Alert = {
  id: string;
  timestamp: string;
  rule_id: string;
  level: number;
  description: string;
  agent_id: string;
  agent_name: string;
  location: string;
  raw: Record<string, unknown>;
};
type CaseItem = {
  id: number;
  title: string;
  description: string;
  status: string;
  severity: string;
  assigned_to: string;
  alert_count: number;
  notes_count: number;
  created_at: string;
  updated_at: string;
};
type CaseNote = {
  id: number;
  case_id: number;
  author: string;
  body: string;
  created_at: string;
};
type CaseDetail = CaseItem & { alerts: Alert[]; notes: CaseNote[] };
type Playbook = {
  id: number;
  name: string;
  description: string;
  command: string;
  trigger_rule_id: string;
  enabled: boolean;
};
type Execution = {
  id: number;
  playbook_id: number;
  playbook_name: string;
  command: string;
  alert_id: string;
  alert_description: string;
  agent_id: string;
  agent_name: string;
  rule_id: string;
  status: string;
  outcome: string;
  requested_at: string;
  approver: string;
};
type ConsoleConfig = { allowed_commands: string[] };
const vulnerabilityStatuses = [
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "in_progress", label: "In progress" },
  { value: "awaiting_maintenance", label: "Awaiting maintenance" },
  { value: "pending_verification", label: "Pending verification" },
  { value: "risk_accepted", label: "Risk accepted" },
  { value: "false_positive", label: "False positive" },
  { value: "resolved", label: "Resolved" },
  { value: "closed", label: "Closed" },
] as const;
type VulnerabilityStatus = (typeof vulnerabilityStatuses)[number]["value"];
type Vulnerability = {
  finding_id: string;
  vulnerability_id: string;
  title: string;
  severity: string;
  score: number | string | null;
  agent_id: string;
  agent_name: string;
  package_name: string;
  package_version: string;
  package_architecture: string;
  os_name: string;
  os_version: string;
  reference: string;
  condition: string;
  active: boolean;
  demo: boolean;
  last_seen_at: string;
  status: VulnerabilityStatus;
  updated_at: string;
  last_note: string;
  last_author: string;
  notes_count: number;
};
type VulnerabilityInventory = {
  items: Vulnerability[];
  source_status: "connected" | "unavailable";
  source_error: string;
};

const navigation: { name: View; icon: typeof LayoutDashboard }[] = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Alerts", icon: Activity },
  { name: "Vulnerabilities", icon: Bug },
  { name: "Cases", icon: FileText },
  { name: "Playbooks", icon: Workflow },
  { name: "Approvals", icon: ShieldCheck },
  { name: "Users", icon: Users },
];

function formatTime(value: string) {
  if (!value) return "Never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function levelName(level: number) {
  if (level >= 12) return "Critical";
  if (level >= 8) return "High";
  if (level >= 4) return "Medium";
  return "Low";
}

function App() {
  const [accessToken, setAccessToken] = useState(() => {
    sessionStorage.removeItem("stackops-api-key");
    return sessionStorage.getItem("stackops-access-token") ?? "";
  });
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [setupRequired, setSetupRequired] = useState(false);
  const [credentials, setCredentials] = useState({ username: "", password: "" });
  const [view, setView] = useState<View>("Overview");
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [vulnerabilityLoading, setVulnerabilityLoading] = useState(false);
  const [vulnerabilitySourceStatus, setVulnerabilitySourceStatus] = useState<"connected" | "unavailable">("unavailable");
  const [vulnerabilityStatusFilter, setVulnerabilityStatusFilter] = useState("open");
  const [vulnerabilitySeverityFilter, setVulnerabilitySeverityFilter] = useState("all");
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<number | null>(null);
  const [caseDetail, setCaseDetail] = useState<CaseDetail | null>(null);
  const [caseDetailLoading, setCaseDetailLoading] = useState(false);
  const [noteText, setNoteText] = useState("");
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [newUser, setNewUser] = useState({ username: "", password: "", role: "analyst" as UserRole });
  const [executions, setExecutions] = useState<Execution[]>([]);
  const [allowedCommands, setAllowedCommands] = useState<string[]>([]);
  const [selectedPlaybook, setSelectedPlaybook] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [showPlaybookForm, setShowPlaybookForm] = useState(false);
  const [playbookForm, setPlaybookForm] = useState({
    name: "",
    description: "",
    command: "firewall-drop",
    trigger_rule_id: "",
  });
  const caseRequestId = useRef(0);
  const sessionGeneration = useRef(0);

  const clearLocalSession = useCallback(() => {
    sessionGeneration.current += 1;
    caseRequestId.current += 1;
    sessionStorage.removeItem("stackops-access-token");
    setAccessToken("");
    setUser(null);
    setView("Overview");
    setAlerts([]);
    setVulnerabilities([]);
    setCases([]);
    setCaseDetail(null);
    setSelectedCaseId(null);
    setCaseDetailLoading(false);
    setNoteText("");
    setPlaybooks([]);
    setExecutions([]);
    setUsers([]);
  }, []);

  const api = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      const headers = new Headers(init?.headers);
      headers.set("Content-Type", "application/json");
      if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
      else headers.delete("Authorization");
      const response = await fetch(path, {
        ...init,
        headers,
      });
      if (!response.ok) {
        const detail: unknown = (await response.json().catch(() => null))?.detail;
        if (response.status === 401 && accessToken) {
          clearLocalSession();
        }
        throw new Error(typeof detail === "string" ? detail : `Request failed (${response.status}).`);
      }
      if (response.status === 204) return undefined as T;
      return response.json() as Promise<T>;
    },
    [accessToken, clearLocalSession],
  );

  useEffect(() => {
    let active = true;
    async function checkSession() {
      try {
        const status = await api<{ setup_required: boolean }>("/api/auth/status");
        if (!active) return;
        setSetupRequired(status.setup_required);
        if (accessToken) setUser(await api<AuthUser>("/api/auth/me"));
      } catch (requestError) {
        if (active) setError(requestError instanceof Error ? requestError.message : "Could not check sign-in status.");
      } finally {
        if (active) setAuthReady(true);
      }
    }
    void checkSession();
    return () => { active = false; };
  }, [accessToken, api]);

  const loadData = useCallback(async () => {
    if (!user) return;
    const generation = sessionGeneration.current;
    setLoading(true);
    setError("");
    try {
      const [nextAlerts, nextCases, nextPlaybooks, nextExecutions, config, nextUsers] = await Promise.all([
        api<Alert[]>("/api/alerts"),
        api<CaseItem[]>("/api/cases"),
        api<Playbook[]>("/api/playbooks"),
        api<Execution[]>("/api/executions"),
        api<ConsoleConfig>("/api/config"),
        user.role === "admin" ? api<UserAccount[]>("/api/users") : Promise.resolve([]),
      ]);
      if (generation !== sessionGeneration.current) return;
      setAlerts(nextAlerts);
      setCases(nextCases);
      setPlaybooks(nextPlaybooks);
      setExecutions(nextExecutions);
      setUsers(nextUsers);
      setAllowedCommands(config.allowed_commands);
      setPlaybookForm((current) => ({
        ...current,
        command: config.allowed_commands.includes(current.command)
          ? current.command
          : config.allowed_commands[0] ?? "",
      }));
    } catch (requestError) {
      if (generation === sessionGeneration.current) {
        setError(requestError instanceof Error ? requestError.message : "Could not load console data.");
      }
    } finally {
      if (generation === sessionGeneration.current) setLoading(false);
    }
  }, [api, user]);

  const loadVulnerabilities = useCallback(async () => {
    if (!user) return;
    const generation = sessionGeneration.current;
    setVulnerabilityLoading(true);
    setError("");
    try {
      const inventory = await api<VulnerabilityInventory>("/api/vulnerabilities");
      if (generation !== sessionGeneration.current) return;
      setVulnerabilities(inventory.items);
      setVulnerabilitySourceStatus(inventory.source_status);
      if (inventory.source_error) {
        setError(`Live Wazuh inventory unavailable; showing saved findings and demo examples. ${inventory.source_error}`);
      }
    } catch (requestError) {
      if (generation === sessionGeneration.current) {
        setError(requestError instanceof Error ? requestError.message : "Could not load vulnerabilities.");
      }
    } finally {
      if (generation === sessionGeneration.current) setVulnerabilityLoading(false);
    }
  }, [api, user]);

  useEffect(() => {
    if (user) void loadData();
  }, [loadData]);

  useEffect(() => {
    if (view === "Vulnerabilities") void loadVulnerabilities();
  }, [loadVulnerabilities, view]);

  const filteredAlerts = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!term) return alerts;
    return alerts.filter((alert) =>
      [alert.description, alert.agent_name, alert.agent_id, alert.rule_id].some((value) =>
        value.toLowerCase().includes(term),
      ),
    );
  }, [alerts, search]);
  const filteredVulnerabilities = useMemo(() => {
    const term = search.trim().toLowerCase();
    return vulnerabilities.filter((item) => {
      const matchesSearch = !term || [
        item.vulnerability_id,
        item.title,
        item.agent_name,
        item.agent_id,
        item.package_name,
        item.package_version,
        item.os_name,
      ].some((value) => value.toLowerCase().includes(term));
      const matchesStatus = vulnerabilityStatusFilter === "all" || item.status === vulnerabilityStatusFilter;
      const matchesSeverity = vulnerabilitySeverityFilter === "all" || item.severity.toLowerCase() === vulnerabilitySeverityFilter;
      return matchesSearch && matchesStatus && matchesSeverity;
    });
  }, [search, vulnerabilities, vulnerabilitySeverityFilter, vulnerabilityStatusFilter]);
  const pendingExecutions = executions.filter((execution) => execution.status === "pending_approval");
  const criticalAlerts = alerts.filter((alert) => alert.level >= 12).length;
  const openCases = cases.filter((item) => item.status !== "closed" && item.status !== "resolved").length;
  const canOperate = user?.role === "admin" || user?.role === "analyst";
  const isAdmin = user?.role === "admin";

  async function submitCredentials(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const result = await api<AuthResponse>(setupRequired ? "/api/auth/setup" : "/api/auth/login", {
        method: "POST",
        body: JSON.stringify(credentials),
      });
      sessionStorage.setItem("stackops-access-token", result.access_token);
      setAccessToken(result.access_token);
      setUser(result.user);
      setCredentials({ username: "", password: "" });
      setNotice(setupRequired ? "Administrator account created." : "Signed in securely.");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not sign in.");
    }
  }
  async function syncAlerts() {
    setNotice("");
    try {
      const result = await api<{ inserted: number }>("/api/alerts/sync", { method: "POST" });
      setNotice(`${result.inserted} new alert${result.inserted === 1 ? "" : "s"} synced.`);
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Alert sync failed.");
    }
  }

  async function updateVulnerability(item: Vulnerability, status: Vulnerability["status"]) {
    if (status === item.status) return;
    if (status === "closed" && !window.confirm(
      item.active
        ? "This finding is still active in Wazuh. Close only if it is covered by a documented exception, false-positive decision, or equivalent approved disposition."
        : "Wazuh no longer reports this finding as active. Close its StackOps tracking record?",
    )) return;
    const note = window.prompt(
      `Add an audit note for status “${status.replaceAll("_", " ")}”.`,
    );
    if (!note?.trim()) return;
    try {
      await api(`/api/vulnerabilities/${item.finding_id}/status`, {
        method: "POST",
        body: JSON.stringify({ status, note: note.trim() }),
      });
      setNotice(`Vulnerability tracking status updated to ${status.replace("_", " ")}.`);
      await loadVulnerabilities();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update vulnerability status.");
    }
  }

  async function createCase(alert?: Alert) {
    const title = alert
      ? `${alert.description || `Wazuh rule ${alert.rule_id}`} — ${alert.agent_name || alert.agent_id || "unknown agent"}`
      : window.prompt("Case title");
    if (!title) return;
    try {
      await api<CaseItem>("/api/cases", {
        method: "POST",
        body: JSON.stringify({
          title,
          description: alert ? `Created from Wazuh alert ${alert.id}.` : "",
          severity: alert ? levelName(alert.level).toLowerCase() : "medium",
          alert_id: alert?.id,
        }),
      });
      setNotice("Case created.");
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not create case.");
    }
  }

  async function runPlaybook(playbookId: number, alertId: string) {
    try {
      await api(`/api/playbooks/${playbookId}/runs`, {
        method: "POST",
        body: JSON.stringify({ alert_id: alertId }),
      });
      setNotice("Playbook run queued for operator approval.");
      setView("Approvals");
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not queue playbook.");
    }
  }

  async function decideExecution(executionId: number, decision: "approve" | "reject") {
    try {
      await api(`/api/executions/${executionId}/${decision}`, {
        method: "POST",
      });
      setNotice(decision === "approve" ? "Approved action sent to Wazuh." : "Playbook run rejected.");
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update playbook run.");
      await loadData();
    }
  }

  async function createPlaybook(event: React.FormEvent) {
    event.preventDefault();
    try {
      await api("/api/playbooks", { method: "POST", body: JSON.stringify(playbookForm) });
      setPlaybookForm({ name: "", description: "", command: "firewall-drop", trigger_rule_id: "" });
      setShowPlaybookForm(false);
      setNotice("Playbook saved.");
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not save playbook.");
    }
  }

  async function togglePlaybook(playbook: Playbook) {
    try {
      await api(`/api/playbooks/${playbook.id}`, {
        method: "PUT",
        body: JSON.stringify({ ...playbook, enabled: !playbook.enabled }),
      });
      setNotice(`Playbook ${playbook.enabled ? "disabled" : "enabled"}.`);
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update playbook.");
    }
  }

  async function updateCaseStatus(item: CaseItem, status: string) {
    try {
      const updated = await api<CaseItem>(`/api/cases/${item.id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      if (selectedCaseId === item.id && caseDetail) {
        setCaseDetail({ ...caseDetail, ...updated });
      }
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update case.");
    }
  }

  async function openCase(item: CaseItem) {
    const requestId = ++caseRequestId.current;
    setSelectedCaseId(item.id);
    setCaseDetail(null);
    setCaseDetailLoading(true);
    setError("");
    try {
      const detail = await api<CaseDetail>(`/api/cases/${item.id}`);
      if (requestId === caseRequestId.current) setCaseDetail(detail);
    } catch (requestError) {
      if (requestId === caseRequestId.current) {
        setError(requestError instanceof Error ? requestError.message : "Could not load case details.");
      }
    } finally {
      if (requestId === caseRequestId.current) setCaseDetailLoading(false);
    }
  }

  function closeCase() {
    caseRequestId.current += 1;
    setSelectedCaseId(null);
    setCaseDetail(null);
    setCaseDetailLoading(false);
    setNoteText("");
  }

  async function addCaseNote(event: React.FormEvent) {
    event.preventDefault();
    if (!caseDetail || !noteText.trim()) return;
    try {
      await api<CaseNote>(`/api/cases/${caseDetail.id}/notes`, {
        method: "POST",
        body: JSON.stringify({ body: noteText.trim() }),
      });
      setNoteText("");
      setNotice("Investigation note added to the case.");
      const detail = await api<CaseDetail>(`/api/cases/${caseDetail.id}`);
      setCaseDetail(detail);
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not add case note.");
    }
  }

  async function editCaseDetails(item: CaseItem) {
    const description = window.prompt(
      "Edit the case summary. Existing text will be replaced.",
      item.description,
    );
    if (description === null) return;
    try {
      await api(`/api/cases/${item.id}`, {
        method: "PATCH",
        body: JSON.stringify({ description }),
      });
      if (selectedCaseId === item.id) {
        setCaseDetail(await api<CaseDetail>(`/api/cases/${item.id}`));
      }
      setNotice("Case investigation details updated.");
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update case details.");
    }
  }

  async function signOut() {
    let logoutFailed = false;
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch { logoutFailed = true; }
    clearLocalSession();
    setNotice(logoutFailed ? "Signed out locally; the server could not confirm session revocation." : "Signed out.");
  }

  async function createUser(event: React.FormEvent) {
    event.preventDefault();
    try {
      await api("/api/users", { method: "POST", body: JSON.stringify(newUser) });
      setNewUser({ username: "", password: "", role: "analyst" });
      setNotice("User account created.");
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not create user.");
    }
  }

  async function updateUser(account: UserAccount, changes: Partial<Pick<UserAccount, "role" | "is_active">>) {
    try {
      await api(`/api/users/${account.id}`, { method: "PATCH", body: JSON.stringify(changes) });
      setNotice(`Updated ${account.username}'s account.`);
      await loadData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update user.");
    }
  }

  if (!authReady) {
    return <main className="login-shell"><div className="login-card"><div className="brand-mark"><Shield size={22} /></div><p className="muted">Checking your secure session…</p></div></main>;
  }

  if (!user) {
    return (
      <main className="login-shell">
        <form className="login-card" onSubmit={(event) => void submitCredentials(event)}>
          <div className="brand-mark"><Shield size={22} /></div>
          <p className="eyebrow">WAZUH SECURITY OPERATIONS</p>
          <h1>{setupRequired ? "Create your administrator" : "Welcome back"}</h1>
          <p className="muted">{setupRequired ? "Set up the first administrator account to secure this console." : "Sign in with your StackOps account."}</p>
          <label htmlFor="username">Username</label>
          <input id="username" autoFocus autoComplete="username" required minLength={3} maxLength={64} value={credentials.username} onChange={(event) => setCredentials({ ...credentials, username: event.target.value })} placeholder="Your username" />
          <label htmlFor="password">Password</label>
          <input id="password" type="password" autoComplete={setupRequired ? "new-password" : "current-password"} required minLength={12} maxLength={128} value={credentials.password} onChange={(event) => setCredentials({ ...credentials, password: event.target.value })} placeholder="At least 12 characters" />
          {error && <div className="error-banner">{error}</div>}
          <button className="primary-button full-width" type="submit"><LockKeyhole size={16} /> {setupRequired ? "Create admin account" : "Sign in"}</button>
        </form>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={21} /></div>
          <div><strong>StackOps</strong><span>Wazuh SOC</span></div>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <div className="workspace-card"><span className="online-dot" /> Security Operations <ChevronRight size={14} /></div>
        <div className="nav-label">OPERATIONS</div>
        <nav>
          {navigation.filter(({ name }) => name !== "Users" || isAdmin).map(({ name, icon: Icon }) => (
            <button key={name} className={`nav-item ${view === name ? "active" : ""}`} onClick={() => setView(name)}>
              <Icon size={17} />
              <span>{name}</span>
              {name === "Approvals" && pendingExecutions.length > 0 && <span className="nav-count">{pendingExecutions.length}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="connection-card">
            <span className="connection-icon"><Fingerprint size={16} /></span>
            <div><strong>{user.username}</strong><span>{user.role} account</span></div>
            <span className="online-dot" />
          </div>
          <button className="signout-button" onClick={() => void signOut()}><LockKeyhole size={15} /> Sign out</button>
          <div className="version-text">STACKOPS CONSOLE <span>v0.1</span></div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumbs"><span>Security Operations</span><ChevronRight size={14} /><strong>{view}</strong></div>
          <div className="top-actions">
            <span className="live-status"><span className="online-dot" /> LIVE</span>
            <button className="icon-button" title="Refresh data" onClick={() => view === "Vulnerabilities" ? void loadVulnerabilities() : void loadData()}><RefreshCw size={16} className={loading || vulnerabilityLoading ? "spin" : ""} /></button>
            <span className="role-badge">{user.role}</span>
            <div className="avatar">{user.username.slice(0, 2).toUpperCase()}</div>
          </div>
        </header>

        <section className="page-content">
          {(error || notice) && (
            <div className={error ? "error-banner page-banner" : "notice-banner page-banner"}>
              {error ? <AlertTriangle size={16} /> : <CheckCircle2 size={16} />}
              <span>{error || notice}</span>
              <button onClick={() => { setError(""); setNotice(""); }} aria-label="Dismiss"><X size={15} /></button>
            </div>
          )}
          {view === "Overview" && (
            <>
              <PageHeading eyebrow="SECURITY OPERATIONS CENTER" title={`Good day, ${user.username}`} subtitle="Your Wazuh alert triage and response workspace." action={canOperate && <button className="secondary-button" onClick={() => void syncAlerts()}><ArrowDownToLine size={15} /> Sync Wazuh alerts</button>} />
              <div className="metric-grid">
                <Metric icon={Activity} label="Total alerts" value={alerts.length} detail="Latest ingested events" tone="blue" />
                <Metric icon={ShieldAlert} label="Critical alerts" value={criticalAlerts} detail="Level 12 and above" tone="red" />
                <Metric icon={FileText} label="Open cases" value={openCases} detail={`${cases.length} total cases`} tone="amber" />
                <Metric icon={Clock3} label="Pending approvals" value={pendingExecutions.length} detail="Operator review required" tone="violet" />
              </div>
              <div className="dashboard-grid">
                <section className="panel alerts-panel">
                  <PanelTitle title="Recent alerts" subtitle="Latest events received from Wazuh" action={<button className="text-button" onClick={() => setView("Alerts")}>View all <ArrowUpRight size={14} /></button>} />
                  <AlertTable alerts={alerts.slice(0, 5)} playbooks={playbooks} selectedPlaybook={selectedPlaybook} setSelectedPlaybook={setSelectedPlaybook} createCase={createCase} runPlaybook={runPlaybook} canOperate={canOperate} />
                </section>
                <section className="panel queue-panel">
                  <PanelTitle title="Approval queue" subtitle="Actions waiting for review" action={<button className="text-button" onClick={() => setView("Approvals")}>Review queue <ArrowUpRight size={14} /></button>} />
                  {pendingExecutions.length === 0 ? <EmptyState icon={ShieldCheck} title="Nothing to approve" detail="Triggered playbook runs will appear here." /> :
                    pendingExecutions.slice(0, 4).map((execution) => <ExecutionSummary key={execution.id} execution={execution} />)}
                  <div className="approval-note"><LockKeyhole size={14} /> Responses are never sent without operator approval.</div>
                </section>
              </div>
            </>
          )}

          {view === "Alerts" && (
            <>
              <PageHeading eyebrow="WAZUH EVENT STREAM" title="Alerts" subtitle="Triage events ingested from your Wazuh Indexer." action={canOperate && <button className="primary-button" onClick={() => void syncAlerts()}><ArrowDownToLine size={15} /> Sync alerts</button>} />
              <div className="toolbar">
                <div className="search-box"><Search size={16} /><input placeholder="Search description, agent, or rule…" value={search} onChange={(event) => setSearch(event.target.value)} /></div>
                <span className="result-count">{filteredAlerts.length} alerts</span>
              </div>
              <section className="panel table-panel">
                <AlertTable alerts={filteredAlerts} playbooks={playbooks} selectedPlaybook={selectedPlaybook} setSelectedPlaybook={setSelectedPlaybook} createCase={createCase} runPlaybook={runPlaybook} canOperate={canOperate} />
                {filteredAlerts.length === 0 && <EmptyState icon={Activity} title="No alerts to show" detail="Sync alerts or configure Wazuh Indexer connectivity to get started." />}
              </section>
            </>
          )}

          {view === "Vulnerabilities" && (
            <>
              <PageHeading
                eyebrow="WAZUH THREAT INTELLIGENCE"
                title="Vulnerability management"
                subtitle="Review active endpoint findings, track remediation, and record verified closure."
                action={<button className="primary-button" onClick={() => void loadVulnerabilities()} disabled={vulnerabilityLoading}><RefreshCw size={15} className={vulnerabilityLoading ? "spin" : ""} /> Refresh inventory</button>}
              />
              <div className="vulnerability-summary">
                <div className="vulnerability-summary-icon"><Bug size={19} /></div>
                <div><strong>{vulnerabilities.filter((item) => item.active && !item.demo).length.toLocaleString()} active inventory findings</strong><span>{vulnerabilities.some((item) => item.demo) ? `Synthetic examples are labeled · Wazuh source ${vulnerabilitySourceStatus}` : `Wazuh source ${vulnerabilitySourceStatus} · refreshed on demand`}</span></div>
                <div className="vulnerability-summary-note"><LockKeyhole size={14} /> Package changes are performed on the endpoint, not by this console.</div>
              </div>
              <div className="toolbar vulnerability-toolbar">
                <div className="search-box"><Search size={16} /><input placeholder="Search CVE, package, agent, or OS…" value={search} onChange={(event) => setSearch(event.target.value)} /></div>
                <div className="vulnerability-filters">
                  <select aria-label="Filter by severity" value={vulnerabilitySeverityFilter} onChange={(event) => setVulnerabilitySeverityFilter(event.target.value)}>
                    <option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
                  </select>
                  <select aria-label="Filter by tracking status" value={vulnerabilityStatusFilter} onChange={(event) => setVulnerabilityStatusFilter(event.target.value)}>
                    <option value="all">All statuses</option>{vulnerabilityStatuses.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
                  </select>
                  <span className="result-count">{filteredVulnerabilities.length} shown</span>
                </div>
              </div>
              <section className="panel table-panel vulnerability-panel">
                {vulnerabilityLoading && vulnerabilities.length === 0 ? <div className="vulnerability-loading"><RefreshCw size={17} className="spin" /> Fetching current Wazuh inventory…</div> :
                  filteredVulnerabilities.length === 0 ? <EmptyState icon={PackageCheck} title={vulnerabilities.length ? "No findings match these filters" : "No vulnerability findings yet"} detail={vulnerabilities.length ? "Try another status, severity, or search term." : "Check Wazuh vulnerability detection and Indexer connectivity, then refresh the inventory."} /> :
                    <div className="table-scroll"><table><thead><tr><th>VULNERABILITY</th><th>SEVERITY</th><th>AFFECTED PACKAGE</th><th>ENDPOINT</th><th>TRACKING</th><th>UPDATE STATUS</th></tr></thead>
                      <tbody>{filteredVulnerabilities.map((item) => {
                        return <tr key={item.finding_id}>
                          <td className="vulnerability-name">
                            <strong>{item.vulnerability_id || item.title || "Unidentified vulnerability"}</strong>
                            <div><span className={`inventory-indicator ${item.demo ? "demo" : item.active ? "active" : "cleared"}`}>{item.demo ? "Demo sample · not from Wazuh" : item.active ? "Active in Wazuh" : "No longer in active inventory"}</span></div>
                            <div className="sub-cell">{item.title || item.condition || "Wazuh detected vulnerable software"}</div>
                            {item.reference && <a className="vulnerability-reference" href={item.reference} target="_blank" rel="noreferrer">Wazuh CTI <ExternalLink size={11} /></a>}
                          </td>
                          <td><span className={`severity-pill ${item.severity.toLowerCase() === "critical" ? "critical" : item.severity.toLowerCase() === "high" ? "high" : item.severity.toLowerCase() === "low" ? "low" : "medium"}`}>{item.severity || "Unknown"}{item.score !== null && item.score !== "" ? ` · ${item.score}` : ""}</span></td>
                          <td><strong>{item.package_name || "Unknown package"}</strong><div className="sub-cell">{item.package_version || "Version unavailable"}{item.package_architecture ? ` · ${item.package_architecture}` : ""}</div></td>
                          <td><strong>{item.agent_name || item.agent_id || "Unknown agent"}</strong><div className="sub-cell">{item.agent_id ? `Agent ${item.agent_id}` : ""}{item.os_name ? ` · ${item.os_name} ${item.os_version}` : ""}</div></td>
                          <td><span className={`vulnerability-status ${item.status}`}>{item.status.replaceAll("_", " ")}</span>{item.notes_count > 0 && <div className="sub-cell">{item.notes_count} remediation update{item.notes_count === 1 ? "" : "s"}</div>}{item.last_note && <><div className="vulnerability-note-meta">{item.last_author || "Analyst"}{item.updated_at ? ` · ${new Date(item.updated_at).toLocaleDateString()}` : ""}</div><div className="vulnerability-last-note" title={item.last_note}>{item.last_note}</div></>}</td>
                          <td><select className="vulnerability-status-select" aria-label={`Set status for ${item.vulnerability_id || item.package_name}`} value={item.status} disabled={!canOperate} onChange={(event) => {
                            const status = vulnerabilityStatuses.find(({ value }) => value === event.target.value)?.value;
                            if (status) void updateVulnerability(item, status);
                          }}>
                            {vulnerabilityStatuses.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
                          </select></td>
                        </tr>;
                      })}</tbody></table></div>}
              </section>
              <p className="vulnerability-disclaimer">StackOps-only statuses include acknowledged, awaiting maintenance, pending verification, risk accepted, and false positive. Remediation statuses and notes are stored locally; Wazuh remains the source of truth for active inventory.</p>
            </>
          )}

          {view === "Cases" && (
            selectedCaseId === null ? (
              <>
                <PageHeading eyebrow="INCIDENT MANAGEMENT" title="Cases" subtitle="Track investigations, ownership, and linked Wazuh alerts." action={canOperate && <button className="primary-button" onClick={() => void createCase()}><Plus size={16} /> New case</button>} />
                <section className="panel table-panel">
                  {cases.length === 0 ? <EmptyState icon={FileText} title="No cases yet" detail="Create a case from an alert or start an investigation." /> :
                    <div className="table-scroll"><table><thead><tr><th>CASE</th><th>SEVERITY</th><th>STATUS</th><th>ALERTS</th><th>NOTES</th><th>ASSIGNEE</th><th>UPDATED</th><th /></tr></thead>
                      <tbody>{cases.map((item) => <tr key={item.id}>
                        <td><div className="case-name"><span className="case-id">CS-{String(item.id).padStart(4, "0")}</span><strong>{item.title}</strong></div><div className="sub-cell">{item.description || "No summary"}</div></td>
                        <td><span className={`severity-pill ${item.severity}`}>{item.severity}</span></td>
                        <td><select className={`status-select ${item.status}`} value={item.status} disabled={!canOperate} onChange={(event) => void updateCaseStatus(item, event.target.value)}><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="closed">Closed</option></select></td>
                        <td><span className="count-cell"><Activity size={14} /> {item.alert_count}</span></td>
                        <td>{item.notes_count}</td>
                        <td>{item.assigned_to || <span className="muted">Unassigned</span>}</td>
                        <td className="muted">{formatTime(item.updated_at)}</td>
                        <td><button className="text-button" onClick={() => void openCase(item)}>Open ticket <ChevronRight size={13} /></button></td>
                      </tr>)}</tbody></table></div>}
                </section>
              </>
            ) : caseDetail ? (
              <>
                <PageHeading
                  eyebrow={`CASE CS-${String(caseDetail.id).padStart(4, "0")}`}
                  title={caseDetail.title}
                  subtitle="Investigation record, linked evidence, and analyst activity."
                  action={<button className="secondary-button" onClick={closeCase}><ChevronRight size={14} className="back-icon" /> Back to cases</button>}
                />
                <div className="case-detail-grid">
                  <div className="case-detail-main">
                    <section className="panel case-summary-panel">
                      <div className="panel-title">
                        <div><h2>Case overview</h2><p>Summary and current ownership</p></div>
                        {canOperate && <button className="text-button" onClick={() => void editCaseDetails(caseDetail)}><FileText size={13} /> Edit summary</button>}
                      </div>
                      <div className="case-properties">
                        <div className="case-property"><span>Status</span><select className={`status-select ${caseDetail.status}`} value={caseDetail.status} disabled={!canOperate} onChange={(event) => void updateCaseStatus(caseDetail, event.target.value)}><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="closed">Closed</option></select></div>
                        <div className="case-property"><span>Severity</span><strong><span className={`severity-pill ${caseDetail.severity}`}>{caseDetail.severity}</span></strong></div>
                        <div className="case-property"><span>Assignee</span><strong>{caseDetail.assigned_to || "Unassigned"}</strong></div>
                        <div className="case-property"><span>Created</span><strong>{formatTime(caseDetail.created_at)}</strong></div>
                      </div>
                      <div className="case-summary-copy">
                        <h3>Summary</h3>
                        <p>{caseDetail.description || "No case summary has been added."}</p>
                      </div>
                    </section>

                    <section className="panel linked-alerts-panel">
                      <PanelTitle title={`Linked alerts (${caseDetail.alerts.length})`} subtitle="Evidence associated with this investigation" />
                      {caseDetail.alerts.length === 0 ? <EmptyState icon={Activity} title="No linked alerts" detail="Create a case from an alert to link evidence." /> :
                        <div className="linked-alert-list">{caseDetail.alerts.map((alert) => (
                          <article className="linked-alert" key={alert.id}>
                            <div className="linked-alert-heading"><strong>{alert.description || "Wazuh alert"}</strong><span className="rule-chip">Rule {alert.rule_id || "—"}</span></div>
                            <div className="linked-alert-meta">
                              <span className={`severity-pill ${levelName(alert.level).toLowerCase()}`}>{alert.level} · {levelName(alert.level)}</span>
                              <span>{alert.agent_name || "Unknown agent"} ({alert.agent_id || "no agent ID"})</span>
                              <time>{formatTime(alert.timestamp)}</time>
                            </div>
                          </article>
                        ))}</div>}
                    </section>
                  </div>

                  <section className="panel case-notes-panel">
                    <PanelTitle title={`Analyst notes (${caseDetail.notes.length})`} subtitle="Append-only investigation timeline" />
                    {caseDetail.notes.length === 0 ? <EmptyState icon={FileText} title="No analyst notes yet" detail="Add the first investigation update below." /> :
                      <div className="case-note-list">{caseDetail.notes.map((note) => (
                        <article className="case-note" key={note.id}>
                          <div className="note-marker"><Fingerprint size={15} /></div>
                          <div className="note-content">
                            <div className="note-heading"><strong>{note.author}</strong><time>{formatTime(note.created_at)}</time></div>
                            <p>{note.body}</p>
                          </div>
                        </article>
                      ))}</div>}
                    {canOperate ? <form className="case-note-form" onSubmit={(event) => void addCaseNote(event)}>
                      <label>Investigation update<textarea required maxLength={5000} rows={5} value={noteText} onChange={(event) => setNoteText(event.target.value)} placeholder="Record evidence reviewed, findings, and next steps…" /></label>
                      <div className="note-form-footer"><span>Notes are timestamped and attributed to your account.</span><button className="primary-button" type="submit" disabled={!noteText.trim()}><Plus size={14} /> Add note</button></div>
                    </form> : <div className="case-note-form"><span className="muted">Viewer access is read-only.</span></div>}
                  </section>
                </div>
              </>
            ) : (
              <section className="panel case-loading">
                <p>{caseDetailLoading ? "Loading case details…" : "Could not load this case."}</p>
                <button className="secondary-button" onClick={closeCase}>Back to cases</button>
              </section>
            )
          )}

          {view === "Playbooks" && (
            <>
              <PageHeading eyebrow="AUTOMATED RESPONSE" title="Playbooks" subtitle="Define Wazuh active responses and optional rule-based triggers." action={isAdmin && <button className="primary-button" onClick={() => setShowPlaybookForm((show) => !show)}><Plus size={16} /> New playbook</button>} />
              {showPlaybookForm && <form className="panel playbook-form" onSubmit={(event) => void createPlaybook(event)}>
                <div className="form-heading"><div><h3>Create playbook</h3><p>Rule-matched runs wait in the approval queue before any action is sent.</p></div><button type="button" className="icon-button" onClick={() => setShowPlaybookForm(false)}><X size={16} /></button></div>
                <div className="form-grid">
                  <label>Name<input required maxLength={120} value={playbookForm.name} onChange={(event) => setPlaybookForm({ ...playbookForm, name: event.target.value })} placeholder="e.g. Block suspicious source" /></label>
                  <label>Wazuh rule ID trigger <span className="optional">(optional)</span><input value={playbookForm.trigger_rule_id} onChange={(event) => setPlaybookForm({ ...playbookForm, trigger_rule_id: event.target.value })} placeholder="e.g. 5710" /></label>
                  <label className="wide-field">Description<input value={playbookForm.description} onChange={(event) => setPlaybookForm({ ...playbookForm, description: event.target.value })} placeholder="What this response does" /></label>
                  <label>Wazuh active response command<input required list="allowed-commands" value={playbookForm.command} onChange={(event) => setPlaybookForm({ ...playbookForm, command: event.target.value })} placeholder="firewall-drop" /><datalist id="allowed-commands">{allowedCommands.map((command) => <option key={command} value={command} />)}</datalist><span className="field-hint">Only server-allowlisted commands can be saved.</span></label>
                </div>
                <div className="form-footer"><span><LockKeyhole size={14} /> Operator approval is required for every run.</span>{allowedCommands.length === 0 && <span className="field-hint">No commands allowed. Configure WAZUH_ALLOWED_COMMANDS.</span>}<button className="primary-button" type="submit" disabled={allowedCommands.length === 0}>Save playbook</button></div>
              </form>}
              {playbooks.length === 0 ? <section className="panel"><EmptyState icon={Workflow} title="No playbooks configured" detail="Create a response playbook to begin." /></section> :
                <div className="playbook-grid">{playbooks.map((playbook) => <article className="panel playbook-card" key={playbook.id}>
                  <div className="playbook-icon"><Workflow size={19} /></div><div className="playbook-top"><span className={`enabled-pill ${playbook.enabled ? "enabled" : "disabled"}`}>{playbook.enabled ? "Enabled" : "Disabled"}</span><span className="playbook-id">PB-{String(playbook.id).padStart(3, "0")}</span></div>
                  <h3>{playbook.name}</h3><p>{playbook.description || "No description provided."}</p>
                  <div className="playbook-meta"><span><Shield size={14} /> {playbook.command}</span><span><CircleDot size={13} /> {playbook.trigger_rule_id ? `Rule ${playbook.trigger_rule_id}` : "Manual trigger"}</span></div>
                  <div className="playbook-foot"><span><LockKeyhole size={13} /> Approval required</span>{isAdmin && <button className="text-button" onClick={() => void togglePlaybook(playbook)}>{playbook.enabled ? "Disable" : "Enable"}</button>}<span>{executions.filter((run) => run.playbook_id === playbook.id).length} runs</span></div>
                </article>)}</div>}
            </>
          )}

          {view === "Approvals" && (
            <>
              <PageHeading eyebrow="HUMAN-IN-THE-LOOP RESPONSE" title="Approval queue" subtitle="Review each proposed Wazuh active response before it runs." />
              <div className="approval-banner"><ShieldCheck size={18} /><div><strong>Operator approval is enforced</strong><span>Every action is recorded with its approver and outcome. No playbook action is run automatically.</span></div></div>
              <section className="panel table-panel">
                {executions.length === 0 ? <EmptyState icon={CheckCircle2} title="No playbook runs" detail="Run a playbook from an alert, or configure a matching rule trigger." /> :
                  <div className="table-scroll"><table><thead><tr><th>PLAYBOOK RUN</th><th>ALERT / AGENT</th><th>STATUS</th><th>REQUESTED</th><th>APPROVER</th><th /></tr></thead>
                    <tbody>{executions.map((execution) => <tr key={execution.id}>
                      <td><strong>{execution.playbook_name}</strong><div className="sub-cell">Action: {execution.command}</div><div className="sub-cell">{execution.outcome}</div></td>
                      <td><div>{execution.alert_description || `Rule ${execution.rule_id}`}</div><div className="sub-cell">{execution.agent_name || execution.agent_id || "Agent not identified"}</div></td>
                      <td><span className={`run-status ${execution.status}`}>{execution.status.replace("_", " ")}</span></td>
                      <td className="muted">{formatTime(execution.requested_at)}</td>
                      <td>{execution.approver || <span className="muted">—</span>}</td>
                      <td>{canOperate && execution.status === "pending_approval" && <div className="row-actions"><button title="Approve and execute" className="approve-button" onClick={() => void decideExecution(execution.id, "approve")}><Check size={15} /> Approve</button><button title="Reject" className="reject-button" onClick={() => void decideExecution(execution.id, "reject")}><X size={15} /></button></div>}</td>
                    </tr>)}</tbody></table></div>}
              </section>
            </>
          )}
          {view === "Users" && isAdmin && (
            <>
              <PageHeading eyebrow="ACCESS CONTROL" title="User management" subtitle="Create accounts and assign least-privilege console roles." />
              <form className="panel user-form" onSubmit={(event) => void createUser(event)}>
                <div className="form-heading"><div><h3>Add a user</h3><p>Passwords must contain at least 12 characters.</p></div></div>
                <div className="form-grid">
                  <label>Username<input required minLength={3} maxLength={64} pattern="[A-Za-z0-9._-]+" autoComplete="off" value={newUser.username} onChange={(event) => setNewUser({ ...newUser, username: event.target.value })} /></label>
                  <label>Temporary password<input required type="password" minLength={12} maxLength={128} autoComplete="new-password" value={newUser.password} onChange={(event) => setNewUser({ ...newUser, password: event.target.value })} /></label>
                  <label>Role<select value={newUser.role} onChange={(event) => setNewUser({ ...newUser, role: event.target.value as UserRole })}><option value="analyst">Analyst</option><option value="viewer">Viewer</option><option value="admin">Admin</option></select></label>
                </div>
                <div className="form-footer"><span><LockKeyhole size={14} /> Accounts are stored locally with hashed passwords.</span><button className="primary-button" type="submit">Create account</button></div>
              </form>
              <section className="panel table-panel">
                <div className="table-scroll"><table><thead><tr><th>ACCOUNT</th><th>ROLE</th><th>STATUS</th><th>LAST SIGN-IN</th><th>CREATED</th><th /></tr></thead>
                  <tbody>{users.map((account) => <tr key={account.id}>
                    <td><strong>{account.username}</strong>{account.id === user.id && <span className="muted"> · you</span>}</td>
                    <td><select className="status-select" value={account.role} disabled={account.id === user.id} onChange={(event) => void updateUser(account, { role: event.target.value as UserRole })}><option value="admin">Admin</option><option value="analyst">Analyst</option><option value="viewer">Viewer</option></select></td>
                    <td><span className={`enabled-pill ${account.is_active ? "enabled" : "disabled"}`}>{account.is_active ? "Active" : "Disabled"}</span></td>
                    <td className="muted">{formatTime(account.last_login_at)}</td>
                    <td className="muted">{formatTime(account.created_at)}</td>
                    <td>{account.id !== user.id && <button className="text-button" onClick={() => void updateUser(account, { is_active: !account.is_active })}>{account.is_active ? "Disable" : "Enable"}</button>}</td>
                  </tr>)}</tbody></table></div>
              </section>
            </>
          )}
        </section>
      </main>
    </div>
  );
}

function PageHeading({ eyebrow, title, subtitle, action }: { eyebrow: string; title: string; subtitle: string; action?: React.ReactNode }) {
  return <div className="page-heading"><div><p className="eyebrow">{eyebrow}</p><h1>{title}</h1><p className="page-subtitle">{subtitle}</p></div>{action}</div>;
}

function Metric({ icon: Icon, label, value, detail, tone }: { icon: typeof Activity; label: string; value: number; detail: string; tone: string }) {
  return <article className="metric-card"><div className={`metric-icon ${tone}`}><Icon size={18} /></div><div className="metric-label">{label}</div><div className="metric-value">{value.toLocaleString()}</div><div className="metric-detail">{detail}</div></article>;
}

function PanelTitle({ title, subtitle, action }: { title: string; subtitle: string; action?: React.ReactNode }) {
  return <div className="panel-title"><div><h2>{title}</h2><p>{subtitle}</p></div>{action}</div>;
}

function AlertTable({
  alerts,
  playbooks,
  selectedPlaybook,
  setSelectedPlaybook,
  createCase,
  runPlaybook,
  canOperate,
}: {
  alerts: Alert[];
  playbooks: Playbook[];
  selectedPlaybook: Record<string, string>;
  setSelectedPlaybook: (value: Record<string, string>) => void;
  createCase: (alert: Alert) => void;
  runPlaybook: (playbookId: number, alertId: string) => void;
  canOperate: boolean;
}) {
  if (alerts.length === 0) return <EmptyState icon={Activity} title="No Wazuh alerts yet" detail="Sync alerts or check your Indexer connection." />;
  return <div className="table-scroll"><table><thead><tr><th>ALERT</th><th>RULE</th><th>LEVEL</th><th>AGENT</th><th>TIME</th><th>ACTIONS</th></tr></thead>
    <tbody>{alerts.map((alert) => <tr key={alert.id}>
      <td className="alert-description"><strong>{alert.description || "Wazuh alert"}</strong><div className="sub-cell">{alert.raw.demo === true && <span className="demo-tag">DEMO</span>}{alert.location || "—"}</div></td>
      <td><span className="rule-chip">{alert.rule_id || "—"}</span></td>
      <td><span className={`severity-pill ${levelName(alert.level).toLowerCase()}`}>{alert.level} · {levelName(alert.level)}</span></td>
      <td><div className="agent-name">{alert.agent_name || "Unknown agent"}</div><div className="sub-cell">{alert.agent_id || "No agent ID"}</div></td>
      <td className="muted time-cell">{formatTime(alert.timestamp)}</td>
      <td>{canOperate ? <div className="alert-actions">
        <button className="table-action" title="Create a case from this alert" onClick={() => createCase(alert)}><Plus size={14} /> Case</button>
        {playbooks.filter((playbook) => playbook.enabled).length > 0 && <>
          <select aria-label="Select playbook" className="mini-select" value={selectedPlaybook[alert.id] ?? ""} onChange={(event) => setSelectedPlaybook({ ...selectedPlaybook, [alert.id]: event.target.value })}>
            <option value="">Playbook…</option>{playbooks.filter((playbook) => playbook.enabled).map((playbook) => <option key={playbook.id} value={playbook.id}>{playbook.name}</option>)}
          </select>
          <button className="icon-button small" title="Queue for approval" disabled={!selectedPlaybook[alert.id]} onClick={() => void runPlaybook(Number(selectedPlaybook[alert.id]), alert.id)}><ChevronRight size={15} /></button>
        </>}
      </div> : <span className="muted">Read only</span>}</td>
    </tr>)}</tbody></table></div>;
}

function ExecutionSummary({ execution }: { execution: Execution }) {
  return <div className="execution-summary"><div className="execution-summary-icon"><ShieldAlert size={16} /></div><div className="execution-summary-copy"><strong>{execution.playbook_name}</strong><span>{execution.agent_name || execution.agent_id || "Unknown agent"} · Rule {execution.rule_id || "—"}</span></div><span className="pending-dot" /></div>;
}

function EmptyState({ icon: Icon, title, detail }: { icon: typeof Activity; title: string; detail: string }) {
  return <div className="empty-state"><div className="empty-icon"><Icon size={19} /></div><strong>{title}</strong><span>{detail}</span></div>;
}

export default App;
