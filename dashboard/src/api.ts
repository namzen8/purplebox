// The dashboard talks to the controller's /api, which requires the dashboard token on every request
// (safety rule 9). The static files are served open, so the token is NOT baked into the page: the user
// provides it once and we keep it in sessionStorage. EventSource cannot set an Authorization header, so
// the match event stream is read with fetch + a ReadableStream SSE parser instead.

const TOKEN_KEY = "pbx_token";

export function getToken(): string {
  return sessionStorage.getItem(TOKEN_KEY) ?? "";
}
export function setToken(token: string): void {
  sessionStorage.setItem(TOKEN_KEY, token);
}

function authHeaders(): Record<string, string> {
  return { Authorization: `Bearer ${getToken()}`, "Content-Type": "application/json" };
}

export interface StartBody {
  red: string;
  blue: string;
  target: string;
  seed: number;
  minutes: number;
}

export async function startMatch(body: StartBody): Promise<{ match_id: string }> {
  const res = await fetch("/api/matches", { method: "POST", headers: authHeaders(), body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`start failed: ${res.status} ${await res.text()}`);
  return res.json();
}

export interface SseEvent {
  kind: string;
  data: unknown;
}

// Read the match event stream, calling onEvent for each SSE frame, until the stream ends or stop() is
// called. Returns a stop function.
export function streamEvents(matchId: string, onEvent: (e: SseEvent) => void): () => void {
  const controller = new AbortController();
  (async () => {
    const res = await fetch(`/api/matches/${encodeURIComponent(matchId)}/events`, {
      headers: { Authorization: `Bearer ${getToken()}` },
      signal: controller.signal,
    });
    if (!res.ok || !res.body) throw new Error(`event stream failed: ${res.status}`);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let sep: number;
      while ((sep = buffer.indexOf("\n\n")) >= 0) {
        const frame = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        let kind = "message";
        const dataLines: string[] = [];
        for (const line of frame.split("\n")) {
          if (line.startsWith("event:")) kind = line.slice(6).trim();
          else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
        }
        if (dataLines.length) {
          try {
            onEvent({ kind, data: JSON.parse(dataLines.join("\n")) });
          } catch {
            /* a partial or non-JSON frame: ignore */
          }
        }
      }
    }
  })().catch((err) => {
    if (!controller.signal.aborted) onEvent({ kind: "error", data: String(err) });
  });
  return () => controller.abort();
}

// A cloud model sends prompts, logs and target responses off the machine (NFR-PRIV-2). Local backends
// (the fake attacker/defender and Ollama) do not.
export function isCloudModel(model: string): boolean {
  const m = model.trim().toLowerCase();
  if (!m) return false;
  return !(m.startsWith("fake:") || m.startsWith("ollama/") || m.startsWith("ollama:"));
}
