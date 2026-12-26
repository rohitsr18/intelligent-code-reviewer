export async function downloadCodeClapPackage(osId) {
  const resp = await fetch(`/api/v1/public/downloads/${encodeURIComponent(osId)}`, {
    credentials: "same-origin",
  });
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const j = await resp.json();
      msg = j.detail || msg;
    } catch {
      // keep HTTP status
    }
    throw new Error(msg);
  }
  const sha = resp.headers.get("X-Content-SHA256") || "";
  const disp = resp.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(disp);
  const fname = match ? match[1] : `codeclap-${osId}-bootstrap.zip`;
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fname;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return `${fname} • SHA-256: ${sha.slice(0, 16)}…`;
}
