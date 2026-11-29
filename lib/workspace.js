// Local-only pentest workspace: authorization/scope and analyst notes.

const WORKSPACES_KEY = 'workspaces';

function blankWorkspace(domain) {
  return {
    domain,
    authorized: false,
    scope: [domain],
    startedAt: Date.now(),
    notes: [],
    findingOverrides: {}
  };
}

async function allWorkspaces() {
  return (await chrome.storage.local.get(WORKSPACES_KEY))[WORKSPACES_KEY] || {};
}

export async function getWorkspace(domain) {
  if (!domain) return blankWorkspace('');
  const all = await allWorkspaces();
  return all[domain] ? { ...blankWorkspace(domain), ...all[domain] } : blankWorkspace(domain);
}

export async function saveWorkspace(domain, workspace) {
  const all = await allWorkspaces();
  all[domain] = { ...blankWorkspace(domain), ...workspace, domain, updatedAt: Date.now() };
  await chrome.storage.local.set({ [WORKSPACES_KEY]: all });
}

export async function isAuthorized(domain) {
  const workspace = await getWorkspace(domain);
  return Boolean(workspace.authorized && workspace.scope.includes(domain));
}

export async function setAuthorization(domain, authorized, scope) {
  const workspace = await getWorkspace(domain);
  workspace.authorized = Boolean(authorized);
  workspace.scope = Array.isArray(scope) && scope.length ? scope : [domain];
  await saveWorkspace(domain, workspace);
  return workspace;
}

export async function addNote(domain, text, tags = []) {
  const workspace = await getWorkspace(domain);
  workspace.notes.push({
    id: `n${Date.now()}`,
    text: String(text || '').slice(0, 2000),
    tags: tags.filter(Boolean).map(String),
    createdAt: Date.now()
  });
  await saveWorkspace(domain, workspace);
  return workspace;
}

export async function removeNote(domain, id) {
  const workspace = await getWorkspace(domain);
  workspace.notes = workspace.notes.filter((note) => note.id !== id);
  await saveWorkspace(domain, workspace);
  return workspace;
}

export async function setFindingOverride(domain, findingId, override) {
  const workspace = await getWorkspace(domain);
  workspace.findingOverrides[findingId] = override;
  await saveWorkspace(domain, workspace);
  return workspace;
}

export async function clearWorkspace(domain) {
  const all = await allWorkspaces();
  if (domain) delete all[domain];
  else Object.keys(all).forEach((key) => delete all[key]);
  await chrome.storage.local.set({ [WORKSPACES_KEY]: all });
}
