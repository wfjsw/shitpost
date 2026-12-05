// Minimal same-origin client. The console is served from the same origin as
// the CS API (nginx `/ui/` next to `/_matrix/`), so there is no base URL and
// no CORS. The access token lives in sessionStorage and dies with the tab.

const TOKEN_KEY = "shitpost.token";

export class ApiError extends Error {
  constructor(status, errcode, message) {
    super(message);
    this.status = status;
    this.errcode = errcode || "M_UNKNOWN";
  }
}

export const token = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (value) => sessionStorage.setItem(TOKEN_KEY, value),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

/** Fired when a request comes back 401 so the router can return to login. */
export const unauthorised = new EventTarget();

async function request(method, path, { body, auth = true } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth && token.get()) headers.Authorization = `Bearer ${token.get()}`;

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (cause) {
    throw new ApiError(0, "M_NETWORK", `network error: ${cause.message}`);
  }

  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { error: text.slice(0, 300) };
    }
  }

  if (!response.ok) {
    const error = new ApiError(
      response.status,
      payload?.errcode,
      payload?.error || `${method} ${path} failed with ${response.status}`,
    );
    if (response.status === 401) {
      token.clear();
      unauthorised.dispatchEvent(new Event("expired"));
    }
    throw error;
  }
  return payload;
}

const get = (path) => request("GET", path);
const post = (path, body) => request("POST", path, { body });
const put = (path, body) => request("PUT", path, { body });
const del = (path) => request("DELETE", path);

const mx = "/_matrix/client/v3";
const admin = "/_shitpost/admin";

export const api = {
  login: (user, password) =>
    request("POST", `${mx}/login`, {
      auth: false,
      body: {
        type: "m.login.password",
        identifier: { type: "m.id.user", user },
        password,
      },
    }),
  whoami: () => get(`${mx}/account/whoami`),
  logout: () => post(`${mx}/logout`, {}),

  sync: (query = "timeout=0") => get(`${mx}/sync?${query}`),
  createRoom: (body) => post(`${mx}/createRoom`, body),
  join: (id) => post(`${mx}/join/${encodeURIComponent(id)}`, {}),

  devices: () => get(`${mx}/devices`),
  deleteDevice: (deviceId) => del(`${mx}/devices/${encodeURIComponent(deviceId)}`),

  // Admin lock/suspend: the catalog's own ops (v1 admin/lock|suspend).
  lockUser: (id) => put(`${mx}/../v1/admin/lock/${encodeURIComponent(id)}`, { locked: true }),
  unlockUser: (id) => put(`${mx}/../v1/admin/lock/${encodeURIComponent(id)}`, { locked: false }),
  suspendUser: (id) => put(`${mx}/../v1/admin/suspend/${encodeURIComponent(id)}`, { suspended: true }),
  unsuspendUser: (id) => put(`${mx}/../v1/admin/suspend/${encodeURIComponent(id)}`, { suspended: false }),

  // Console routes, outside the OpenAPI catalog (see README).
  user: (id) => get(`${admin}/users/${encodeURIComponent(id)}`),
  setAdmin: (id, admin) =>
    put(`${admin}/users/${encodeURIComponent(id)}/admin`, { admin }),
  setDeactivated: (id, deactivated) =>
    put(`${admin}/users/${encodeURIComponent(id)}/deactivated`, { deactivated }),
  reports: (kind, page) => get(`${admin}/reports?kind=${encodeURIComponent(kind)}&page=${page}`),
  media: (q, page, quarantined) =>
    get(`${admin}/media?q=${encodeURIComponent(q)}&page=${page}${quarantined === null ? "" : `&quarantined=${quarantined}`}`),
  quarantineMedia: (mediaId, quarantined, safe) =>
    put(`${admin}/media/${encodeURIComponent(mediaId)}`, { quarantined, safe }),
  tokens: () => get(`${admin}/registration-tokens`),
  createToken: (body) => post(`${admin}/registration-tokens`, body),
  updateToken: (token, body) =>
    put(`${admin}/registration-tokens/${encodeURIComponent(token)}`, body),
  deleteToken: (token) => del(`${admin}/registration-tokens/${encodeURIComponent(token)}`),
  deleteGroup: (group, provider) =>
    del(`${admin}/groups/${encodeURIComponent(group)}?provider=${encodeURIComponent(provider)}`),
  room: (id) => get(`${admin}/rooms/${encodeURIComponent(id)}`),
  roomMessages: (id, page) =>
    get(`${admin}/rooms/${encodeURIComponent(id)}/messages?page=${page}`),
  sendMessage: (id, content) =>
    post(`${admin}/rooms/${encodeURIComponent(id)}/send`, { content }),
  setState: (id, type, key, content) =>
    put(
      `${admin}/rooms/${encodeURIComponent(id)}/state/${encodeURIComponent(type)}/${encodeURIComponent(key)}`,
      { content },
    ),
  setRoomVisibility: (id, isPublic) =>
    put(`${admin}/rooms/${encodeURIComponent(id)}/visibility`, { public: isPublic }),
  users: (q, page) =>
    get(`${admin}/users?q=${encodeURIComponent(q)}&page=${page}`),
  groups: () => get(`${admin}/groups`),
  putGroup: (group, permissions, provider) =>
    put(`${admin}/groups`, { group, permissions, provider }),
  addMember: (group, userId, provider) =>
    put(
      `${admin}/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(userId)}?provider=${encodeURIComponent(provider)}`,
    ),
  removeMember: (group, userId, provider) =>
    del(
      `${admin}/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(userId)}?provider=${encodeURIComponent(provider)}`,
    ),
};
