export interface ApiError extends Error {
  status?: number;
}

const TOKEN_KEY = 'sentinel_auth_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = (await res.json()) as { error?: string };
      if (data.error) message = data.error;
    } catch {
      // ignore parse error
    }
    const err = new Error(message) as ApiError;
    err.status = res.status;
    throw err;
  }

  return (await res.json()) as T;
}

export async function downloadReport(format: 'pdf' | 'json' | 'sarif', repositoryId?: string) {
  const token = getStoredToken();
  const qs = new URLSearchParams({ format });
  if (repositoryId) qs.set('repositoryId', repositoryId);
  const res = await fetch(`/api/v1/reports/export?${qs.toString()}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    credentials: 'include',
  });
  if (!res.ok) throw new Error('Report export failed');
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download =
    format === 'pdf'
      ? 'sentinel-security-report.pdf'
      : format === 'sarif'
        ? 'sentinel-report.sarif.json'
        : 'sentinel-report.json';
  a.click();
  URL.revokeObjectURL(url);
}
