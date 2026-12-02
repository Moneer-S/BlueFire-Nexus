import * as Tooltip from "@radix-ui/react-tooltip";
import { useQuery } from "@tanstack/react-query";
import {
  Activity, Bot, Braces, BookOpen, ChevronDown, PanelLeftClose, PanelLeftOpen, FlaskConical, GitCompareArrows, HelpCircle,
  Cloud, FileLock2, Home, ListChecks, Menu, MoreHorizontal, Network, PackageCheck, PlaySquare, Puzzle, ScrollText, Server, Settings, ShieldHalf, SlidersHorizontal, X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { api, DEMO_MODE } from "../lib/api";
import { demoScenario } from "../lib/demo";
import { useProduct } from "../state/ProductContext";
import { useServiceConnection } from "../state/useServiceConnection";
import { AssistanceProvider, useAssistancePanel } from "../state/AssistanceContext";
import { ExperimentAssistant } from "./ExperimentAssistant";
import { LabSessionNotice } from "./LabSessionNotice";
import { WorkspaceSearch } from "./WorkspaceSearch";
import { IconButton } from "./Primitives";
import "./AppShell.css";

const workItems = [
  { to: "/", label: "Overview", icon: Home },
  { to: "/builder", label: "Build", icon: Network },
  { to: "/runs", label: "Runs", icon: PlaySquare },
  { to: "/scoreboard", label: "Scoreboard", icon: ShieldHalf },
  { to: "/detection-lab", label: "Detection Lab", icon: FlaskConical },
  { to: "/compare", label: "Compare", icon: GitCompareArrows },
  { to: "/scenarios", label: "Experiments", icon: ScrollText },
  { to: "/environments", label: "Environments", icon: Server },
  { to: "/settings", label: "Settings", icon: Settings },
];
const settingsItems = [
  { to: "/runners", label: "Runners", icon: Activity },
  { to: "/runner-profiles", label: "Runner Profiles", icon: SlidersHorizontal },
  { to: "/actions", label: "Actions & Plugins", icon: Puzzle },
  { to: "/action-packages", label: "Action Packages", icon: PackageCheck },
];
const moreItems = [
  { to: "/getting-started", label: "Getting Started", icon: ListChecks },
  { to: "/s3-access", label: "S3 access", icon: Cloud },
  { to: "/file-access", label: "File access", icon: FileLock2 },
  { to: "/ad-smb", label: "AD share access", icon: Network },
  { to: "/behaviors", label: "Behaviors", icon: Braces },
  { to: "/research-sources", label: "Research Sources", icon: BookOpen },
  { to: "/ai-planner?view=audit", label: "Proposal audit", icon: Bot },
  { to: "/help", label: "Help & Docs", icon: HelpCircle },
];
const allItems = [...workItems, ...settingsItems, ...moreItems];
// Between the stacked-dock breakpoint and wide desktops.
const assistantRailQuery = "(min-width: 1051px) and (max-width: 1679px)";

function FlameMark() {
  return <svg className="brand-mark" viewBox="0 0 44 52" role="img" aria-label="BlueFire flame"><path d="M24 2c2 10-8 13-4 23 2 4 7 5 8 11 1 5-2 9-6 12 12-1 20-9 20-20 0-9-5-18-18-26Z"/><path className="brand-core" d="M18 21c0 8-10 10-10 20 0 5 4 9 10 9 7 0 12-5 12-12 0-6-4-11-7-14 0 6-4 9-7 8-4-2 1-7 2-11Z"/></svg>;
}

export function AppShell() {
  return <AssistanceProvider><WorkspaceShell /></AssistanceProvider>;
}

function WorkspaceShell() {
  const assistantOpen = useAssistancePanel()?.open;
  const [collapsed, setCollapsed] = useState(() => {
    try { return window.localStorage.getItem("bluefire.navigation.collapsed.v1") === "true"; } catch { return false; }
  });
  useEffect(() => {
    try { window.localStorage.setItem("bluefire.navigation.collapsed.v1", String(collapsed)); } catch { /* Layout remains usable when browser storage is unavailable. */ }
  }, [collapsed]);
  // A docked Assistant on a laptop-width window would leave the work it explains
  // too narrow. Use the icon rail while it is open without changing the saved
  // preference; expanding explicitly keeps labels until the Assistant closes.
  const [dockNeedsRail, setDockNeedsRail] = useState(() => window.matchMedia?.(assistantRailQuery)?.matches ?? false);
  useEffect(() => {
    const query = window.matchMedia?.(assistantRailQuery);
    if (!query) return;
    const update = () => setDockNeedsRail(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  const location = useLocation();
  // A recorded run's live view needs the window's width, so its page uses the
  // icon rail the same way, without changing the saved preference; so does the
  // page of two compared runs, which sets two runs side by side on the same stage,
  // and the scoreboard, which sets two runs' maps side by side in every band.
  const pageNeedsRail = location.pathname.startsWith("/runs/recorded/") || location.pathname.startsWith("/runs/compared/") || location.pathname === "/scoreboard";
  const temporaryRail = pageNeedsRail || (Boolean(assistantOpen) && dockNeedsRail);
  const [labelsBesideAssistant, setLabelsBesideAssistant] = useState(false);
  useEffect(() => { if (!temporaryRail) setLabelsBesideAssistant(false); }, [temporaryRail]);
  const railed = collapsed || (temporaryRail && !labelsBesideAssistant);
  // While the rail is temporary, Collapse only undoes a temporary Expand.
  const toggleNavigation = () => {
    if (!temporaryRail) { setCollapsed((value) => !value); return; }
    if (!railed) { setLabelsBesideAssistant(false); return; }
    if (collapsed) setCollapsed(false);
    setLabelsBesideAssistant(true);
  };
  const [mobileOpen, setMobileOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const sidebarRef = useRef<HTMLElement>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const { theme, scenario, scenarioIsSeededFallback, setScenario } = useProduct();
  const connection = useServiceConnection();
  const catalog = useQuery({ queryKey: ["catalog"], queryFn: api.catalog, retry: 1, staleTime: 60_000 });
  const scenarios = useQuery({ queryKey: ["scenarios"], queryFn: api.scenarios, retry: 1, staleTime: 60_000 });
  useEffect(() => {
    if (theme !== "system") {
      document.documentElement.dataset.theme = theme;
      return;
    }
    const colorScheme = window.matchMedia?.("(prefers-color-scheme: light)");
    if (!colorScheme) return;
    const applySystemTheme = (matches: boolean) => { document.documentElement.dataset.theme = matches ? "light" : "dark"; };
    const handleColorSchemeChange = (event: MediaQueryListEvent) => applySystemTheme(event.matches);
    applySystemTheme(colorScheme.matches);
    colorScheme.addEventListener("change", handleColorSchemeChange);
    return () => colorScheme.removeEventListener("change", handleColorSchemeChange);
  }, [theme]);
  useEffect(() => {
    if (DEMO_MODE || !scenarioIsSeededFallback || scenario.id !== demoScenario.id || !catalog.data || !scenarios.data) return;
    const registered = new Set(catalog.data.behaviors.map((behavior) => behavior.id));
    if (scenario.steps.every((step) => registered.has(step.behavior_id))) return;
    const replacement = scenarios.data.scenarios.find((candidate) => candidate.steps.length > 0 && candidate.steps.every((step) => registered.has(step.behavior_id)));
    // The app chose this plan, not the visitor: it stays an example until the visitor changes it.
    if (replacement) setScenario(structuredClone(replacement), false, true);
  }, [catalog.data, scenario, scenarioIsSeededFallback, scenarios.data, setScenario]);
  useEffect(() => {
    setMobileOpen(false);
    if (location.pathname === "/settings" || settingsItems.some((item) => item.to.split("?")[0] === location.pathname)) setSettingsOpen(true);
    if (moreItems.some((item) => item.to !== "/" && item.to.split("?")[0] === location.pathname)) setMoreOpen(true);
    window.scrollTo({ top: 0, left: 0, behavior: "instant" });
    document.getElementById("main-content")?.scrollTo?.({ top: 0, left: 0, behavior: "instant" });
  }, [location.pathname]);
  useEffect(() => {
    if (!mobileOpen) return;
    const menuButton = menuButtonRef.current;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    sidebarRef.current?.querySelector<HTMLButtonElement>(".mobile-close")?.focus();
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") { event.preventDefault(); setMobileOpen(false); return; }
      if (event.key !== "Tab") return;
      const controls = Array.from(sidebarRef.current?.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), summary') ?? [])
        .filter((control) => getComputedStyle(control).display !== "none" && getComputedStyle(control).visibility !== "hidden");
      const first = controls[0];
      const last = controls.at(-1);
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
    };
    document.addEventListener("keydown", handleKey);
    const viewport = window.matchMedia?.("(max-width: 900px)");
    const handleViewport = (event: MediaQueryListEvent) => { if (!event.matches) setMobileOpen(false); };
    viewport?.addEventListener("change", handleViewport);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", handleKey);
      viewport?.removeEventListener("change", handleViewport);
      menuButton?.focus();
    };
  }, [mobileOpen]);
  const current = allItems.find((item) => item.to.split("?")[0] === location.pathname || (item.to === "/runs" && location.pathname.startsWith("/runs/")))?.label ?? "BlueFire Nexus";
  const renderLink = (item: typeof allItems[number]) => {
    const Icon = item.icon;
    const link = <NavLink to={item.to} end={item.to === "/"} aria-label={item.label} onClick={() => setMobileOpen(false)} className="nav-link"><Icon aria-hidden="true"/><span>{item.label}</span></NavLink>;
    return railed ? <Tooltip.Root key={item.to}><Tooltip.Trigger asChild>{link}</Tooltip.Trigger><Tooltip.Portal><Tooltip.Content className="tooltip" side="right" sideOffset={10}>{item.label}</Tooltip.Content></Tooltip.Portal></Tooltip.Root> : <span key={item.to}>{link}</span>;
  };

  return <>
    <a className="skip-link" href="#main-content" onClick={(event) => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>Skip to content</a>
    <Tooltip.Provider delayDuration={350}>
    <div className={`app-shell workbench-shell ${railed ? "nav-collapsed" : ""}`}>
      <header className="mobile-header" inert={mobileOpen}>
        <button ref={menuButtonRef} aria-label="Open navigation" aria-expanded={mobileOpen} aria-controls="workspace-navigation" onClick={() => setMobileOpen(true)}><Menu /></button>
        <Link className="brand" to="/" aria-label="BlueFire Nexus home"><FlameMark/><span><strong>BlueFire Nexus</strong></span></Link>
        <span role="img" className={`service-light ${connection.light}`} aria-label={connection.title} title={connection.detail} />
      </header>
      <div className={`mobile-scrim ${mobileOpen ? "visible" : ""}`} onClick={() => setMobileOpen(false)} aria-hidden="true" />
      <aside ref={sidebarRef} id="workspace-navigation" className={`sidebar ${mobileOpen ? "mobile-open" : ""}`} role={mobileOpen ? "dialog" : undefined} aria-modal={mobileOpen || undefined} aria-label="Workspace navigation">
        <div className="sidebar-brand-row"><Link className="brand" to="/" aria-label="BlueFire Nexus home" onClick={() => setMobileOpen(false)}><FlameMark/><span><strong>BlueFire Nexus</strong></span></Link><IconButton label={railed ? "Expand navigation" : "Collapse navigation"} className="sidebar-collapse" aria-expanded={!railed} aria-controls="workspace-navigation" onClick={toggleNavigation}>{railed ? <PanelLeftOpen/> : <PanelLeftClose/>}</IconButton><button className="mobile-close" aria-label="Close navigation" onClick={() => setMobileOpen(false)}><X /></button></div>
        <nav aria-label="Primary navigation">
          <div className="nav-group work-nav">{workItems.map(renderLink)}</div>
          <button className="nav-disclosure" aria-label={settingsOpen ? "Hide settings tools" : "Show settings tools"} aria-expanded={settingsOpen} aria-controls="settings-navigation" onClick={() => setSettingsOpen((value) => !value)}><SlidersHorizontal aria-hidden="true"/><span>Settings tools</span><ChevronDown aria-hidden="true"/></button>
          {settingsOpen && <div id="settings-navigation" className="nav-group secondary-nav" aria-label="Settings tools">{settingsItems.map(renderLink)}</div>}
          <button className="nav-disclosure" aria-label={moreOpen ? "Hide more tools" : "Show more tools"} aria-expanded={moreOpen} aria-controls="more-navigation" onClick={() => setMoreOpen((value) => !value)}><MoreHorizontal aria-hidden="true"/><span>More tools</span><ChevronDown aria-hidden="true"/></button>
          {moreOpen && <div id="more-navigation" className="nav-group secondary-nav" aria-label="More tools">{moreItems.map(renderLink)}</div>}
        </nav>
      </aside>
      <div className="workspace-shell" inert={mobileOpen}>
        <header className="workspace-topbar"><WorkspaceSearch destinations={allItems} scenarios={scenarios.data?.scenarios ?? []} current={current} /><div className="topbar-actions"><div className="service-status">{connection.state !== "connected" && connection.state !== "demo" ? <button type="button" className="service-recheck" disabled={connection.checking} onClick={connection.check}>{connection.checking ? "Checking connection" : "Check connection"}</button> : null}<details className="connection-details"><summary aria-label={`${connection.title}. Connection details`}><span className={`service-light ${connection.light}`} role="img" aria-label={connection.title}/><span>{connection.label}</span></summary><div className="connection-panel"><strong>{connection.title}</strong><p>{connection.detail}</p></div></details></div><ExperimentAssistant providers={catalog.data?.ai.providers ?? []} /></div></header>
        <div className={`workspace-content ${assistantOpen ? "assistant-open" : ""}`}><main id="main-content" tabIndex={-1}><LabSessionNotice providers={catalog.data?.ai.providers} /><Outlet /></main><div id="assistant-dock" /></div>
      </div>
    </div>
    </Tooltip.Provider>
  </>;
}
