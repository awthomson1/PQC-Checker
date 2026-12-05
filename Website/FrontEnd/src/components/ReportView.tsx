import type { Report, Status } from "../api";

function Pill({ status, label, tone }: { status?: Status; label?: string; tone?: string }) {
  const t = tone ?? (status === "supported" ? "ok" : status === "error" ? "warn" : "mute");
  const text = label ?? (status === "not_supported" ? "not supported" : status);
  return <span className={`pill ${t}`}>{text}</span>;
}

export default function ReportView({ report: r }: { report: Report }) {
  const [tone, headline] =
    r.result === "supported"
      ? ["ok", "Post-quantum ready"]
      : r.result === "unreachable"
        ? ["warn", "Server unreachable"]
        : ["bad", "Not post-quantum ready"];

  return (
    <>
      <div className={`card banner ${tone}`}>
        <h2>{headline}</h2>
        <div>{r.summary}</div>
        <div className="meta">
          {r.domain}:{r.port} · {r.address}
        </div>
      </div>

      <div className="card">
        <h3>TLS protocol versions</h3>
        <div className="overflow">
          <table>
            <thead>
              <tr>
                <th>Version</th>
                <th>Status</th>
                <th>Cipher / detail</th>
              </tr>
            </thead>
            <tbody>
              {r.protocols.map((p) => (
                <tr key={p.name}>
                  <td>{p.name}</td>
                  <td>
                    {p.status === "supported" && p.deprecated ? (
                      <Pill tone="bad" label="supported (deprecated)" />
                    ) : (
                      <Pill status={p.status} />
                    )}
                  </td>
                  <td>
                    {p.cipher ? <code>{p.cipher}</code> : <span className="detail">{p.detail}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {r.deprecated_protocols_enabled && (
          <p className="detail">⚠ Deprecated protocols (SSLv3, TLS 1.0, TLS 1.1) are enabled.</p>
        )}
      </div>

      <div className="card">
        <h3>Post-quantum key exchange groups (TLS 1.3)</h3>
        {r.pq_groups.length === 0 ? (
          <p className="detail">Not tested: the server does not offer TLS 1.3.</p>
        ) : (
          <div className="overflow">
            <table>
              <thead>
                <tr>
                  <th>Group</th>
                  <th>ID</th>
                  <th>Status</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {r.pq_groups.map((g) => (
                  <tr key={g.id}>
                    <td>
                      <code>{g.name}</code>
                    </td>
                    <td>
                      <code>{g.id}</code>
                    </td>
                    <td>
                      <Pill status={g.status} />
                    </td>
                    <td className="detail">{g.detail ?? g.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
