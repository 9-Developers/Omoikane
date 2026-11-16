import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';

const required = ['RELEASE_TOKEN', 'RELEASE_SERVER', 'RELEASE_REPOSITORY', 'RELEASE_TAG', 'RELEASE_SHA'];
for (const name of required) {
  if (!process.env[name]) throw new Error(`Missing ${name}`);
}
const {
  RELEASE_TOKEN: token,
  RELEASE_SERVER: server,
  RELEASE_REPOSITORY: repository,
  RELEASE_TAG: tag,
  RELEASE_SHA: sha,
} = process.env;
if (!/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(tag)) {
  throw new Error(`Invalid release tag: ${tag}`);
}

const expected = [
  'freebsd-amd64.tar.gz', 'freebsd-arm64.tar.gz',
  'linux-amd64.tar.gz', 'linux-arm64.tar.gz', 'darwin-arm64.tar.gz',
  'windows-amd64.zip', 'windows-arm64.zip',
].map(target => `omoikane-${target}`).sort();
const files = readdirSync('dist').sort();
if (JSON.stringify(files) !== JSON.stringify([...expected, 'SHA256SUMS'].sort())) {
  throw new Error('Release downloads do not match the seven expected platforms');
}
const checksums = expected.map(name =>
  `${createHash('sha256').update(readFileSync(`dist/${name}`)).digest('hex')}  ${name}\n`
).join('');
if (readFileSync('dist/SHA256SUMS', 'utf8') !== checksums) {
  throw new Error('Release checksum verification failed');
}

const base = `${server.replace(/\/$/, '')}/api/v1/repos/${repository}/releases`;
async function request(path, { method = 'GET', json, body, allowMissing = false } = {}) {
  const headers = { Authorization: `token ${token}` };
  if (json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(json);
  }
  const response = await fetch(`${base}${path}`, {
    method, headers, body, signal: AbortSignal.timeout(120_000),
  });
  if (allowMissing && response.status === 404) return null;
  if (!response.ok) throw new Error(`Forgejo ${method} ${path}: HTTP ${response.status}`);
  if (response.status === 204) return null;
  return response.json();
}

let release = await request(`/tags/${encodeURIComponent(tag)}`, { allowMissing: true });
if (release && !release.draft) {
  console.log(`Release ${tag} is already published.`);
  process.exit(0);
}
if (!release) {
  release = await request('', {
    method: 'POST',
    json: {
      tag_name: tag,
      target_commitish: sha,
      name: tag,
      body: `Omoikane ${tag}\n\nDownload the archive for your platform. Verify downloads with SHA256SUMS.`,
      draft: true,
      prerelease: false,
    },
  });
}

// A failed upload leaves a draft; reruns replace its matching attachments.
const attachments = await request(`/${release.id}/assets`);
for (const name of files) {
  for (const attachment of attachments.filter(asset => asset.name === name)) {
    await request(`/${release.id}/assets/${attachment.id}`, { method: 'DELETE' });
  }
  const body = new FormData();
  body.append('attachment', new Blob([readFileSync(`dist/${name}`)]), name);
  await request(`/${release.id}/assets?name=${encodeURIComponent(name)}`, { method: 'POST', body });
}
await request(`/${release.id}`, { method: 'PATCH', json: { draft: false } });
console.log(`Published ${tag} with ${files.length} downloads.`);
