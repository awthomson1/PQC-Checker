import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { checkDomain, type Report } from "./api";
import ReportView from "./components/ReportView";

type State =
  | { kind: "idle" }
  | { kind: "loading"; domain: string }
  | { kind: "error"; message: string }
  | { kind: "done"; report: Report };

const initialDomain = () => new URLSearchParams(location.search).get("domain")?.trim() ?? "";

export default function App() {
  const [input, setInput] = useState(initialDomain);
  const [state, setState] = useState<State>({ kind: "idle" });
  const abort = useRef<AbortController | null>(null);

  const run = useCallback(async (domain: string) => {
    abort.current?.abort();
    const ctl = new AbortController();
    abort.current = ctl;
    setState({ kind: "loading", domain });
    try {
      const report = await checkDomain(domain, ctl.signal);
      setState({ kind: "done", report });
    } catch (e) {
      if (ctl.signal.aborted) return;
      setState({ kind: "error", message: e instanceof Error ? e.message : String(e) });
    }
  }, []);

  // Run a check for a shared ?domain= link, and on back/forward navigation.
  useEffect(() => {
    const fromUrl = () => {
      const d = initialDomain();
      setInput(d);
      if (d) void run(d);
      else {
        abort.current?.abort();
        setState({ kind: "idle" });
      }
    };
    fromUrl();
    window.addEventListener("popstate", fromUrl);
    return () => {
      window.removeEventListener("popstate", fromUrl);
      abort.current?.abort();
    };
  }, [run]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const d = input.trim();
    if (!d) return;
    history.pushState(null, "", `?domain=${encodeURIComponent(d)}`);
    void run(d);
  };

  const loading = state.kind === "loading";

  return (
    <main>
      <h1>PQC Check</h1>
      <p className="sub">Does a server support post-quantum TLS key exchange (e.g. X25519MLKEM768)?</p>
      <form onSubmit={onSubmit}>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="example.com or example.com:8443"
          aria-label="Domain"
          maxLength={300}
          autoFocus
          required
        />
        <button type="submit" disabled={loading}>
          {loading ? "Checking…" : "Check"}
        </button>
      </form>

      {state.kind === "loading" && (
        <div className="card" role="status">
          <span className="spinner" aria-hidden /> Probing <code>{state.domain}</code>… this can take up to
          ~40 seconds.
        </div>
      )}
      {state.kind === "error" && (
        <div className="card banner bad" role="alert">
          <h2>Check failed</h2>
          <div>{state.message}</div>
        </div>
      )}
      {state.kind === "done" && <ReportView report={state.report} />}

      <footer>Probes only the TLS handshake; no data is sent to the target beyond a ClientHello.</footer>
    </main>
  );
}
