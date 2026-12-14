export interface GitHubConfig {
  clientId: string;
  clientSecret: string;
  callbackUrl: string;
  webhookSecret: string;
}

export function getGitHubConfig(): GitHubConfig | null {
  const clientId = process.env.GITHUB_CLIENT_ID?.trim();
  const clientSecret = process.env.GITHUB_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) return null;
  return {
    clientId,
    clientSecret,
    callbackUrl:
      process.env.GITHUB_CALLBACK_URL ?? 'http://localhost:4000/api/v1/integrations/github/callback',
    webhookSecret: process.env.GITHUB_WEBHOOK_SECRET ?? '',
  };
}

export async function exchangeGitHubCode(code: string, config: GitHubConfig): Promise<{
  accessToken: string;
  scope: string;
}> {
  const res = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      client_id: config.clientId,
      client_secret: config.clientSecret,
      code,
      redirect_uri: config.callbackUrl,
    }),
  });
  const data = (await res.json()) as {
    access_token?: string;
    scope?: string;
    error_description?: string;
  };
  if (!data.access_token) {
    throw new Error(data.error_description ?? 'GitHub OAuth token exchange failed.');
  }
  return { accessToken: data.access_token, scope: data.scope ?? 'repo' };
}

export async function fetchGitHubRepos(accessToken: string): Promise<
  Array<{
    id: number;
    full_name: string;
    name: string;
    owner: { login: string };
    default_branch: string;
    clone_url: string;
    private: boolean;
  }>
> {
  const res = await fetch('https://api.github.com/user/repos?per_page=50&sort=updated', {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'Sentinel-Security-Platform',
    },
  });
  if (!res.ok) {
    throw new Error(`GitHub API error (${res.status})`);
  }
  return (await res.json()) as Array<{
    id: number;
    full_name: string;
    name: string;
    owner: { login: string };
    default_branch: string;
    clone_url: string;
    private: boolean;
  }>;
}

export async function fetchGitHubPullRequestDiff(
  accessToken: string,
  repoFullName: string,
  prNumber: number
): Promise<string> {
  const res = await fetch(
    `https://api.github.com/repos/${repoFullName}/pulls/${prNumber}`,
    {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/vnd.github.v3.diff',
        'User-Agent': 'Sentinel-Security-Platform',
      },
    }
  );
  if (!res.ok) {
    throw new Error(`Failed to fetch PR #${prNumber} diff (${res.status})`);
  }
  return res.text();
}

export async function publishGitHubReview(
  accessToken: string,
  repoFullName: string,
  prNumber: number,
  body: string,
  comments: Array<{ path: string; line: number; body: string }>
): Promise<void> {
  const res = await fetch(
    `https://api.github.com/repos/${repoFullName}/pulls/${prNumber}/reviews`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'User-Agent': 'Sentinel-Security-Platform',
      },
      body: JSON.stringify({
        event: 'COMMENT', // Never auto-approve or auto-merge PRs
        body,
        comments: comments.slice(0, 25).map((c) => ({
          path: c.path,
          line: c.line,
          side: 'RIGHT',
          body: c.body,
        })),
      }),
    }
  );
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    throw new Error(`Failed to publish GitHub PR review (${res.status}): ${err.slice(0, 200)}`);
  }
}
