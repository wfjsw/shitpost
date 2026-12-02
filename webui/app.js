// Hash router for the admin console. Views are plain DOM builders; no
// framework, no build step. Every request goes through api.js, which keeps the
// token in sessionStorage and raises M_* errors that the views render inline.

import { ApiError, api, token, unauthorised } from "./api.js";

const view = document.getElementById("view");
const nav = document.getElementById("nav");
const identity = document.getElementById("identity");
const logoutButton = document.getElementById("logout");

const state = {
  userId: null,
  admin: false,
};

// ---------------------------------------------------------------------------
// small DOM helpers
// ---------------------------------------------------------------------------

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(child));
  }
  return node;
}

function notice(kind = "") {
  return el("p", { class: `notice ${kind}`, role: kind === "error" ? "alert" : "status" });
}

function showError(target, error) {
  const message = error instanceof ApiError ? `${error.errcode}: ${error.message}` : String(error);
  target.textContent = message;
  target.className = "notice error";
  target.hidden = false;
}

function fmtTs(ms) {
  if (!ms) return "—";
  return new Date(ms).toISOString().replace("T", " ").slice(0, 16) + "Z";
}

function setBusy(button, busy) {
  button.disabled = busy;
}

// ---------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------

const routes = [
  { pattern: /^#\/login$/, view: loginView, public: true },
  { pattern: /^#\/admin\/users(?:\?(.*))?$/, view: usersView, admin: true },
  { pattern: /^#\/admin\/groups$/, view: groupsView, admin: true },
  { pattern: /^#\/rooms$/, view: roomsView },
  { pattern: /^#\/devices$/, view: devicesView },
];

function navigate(hash) {
  if (location.hash === hash) render();
  else location.hash = hash;
}

function currentRoute() {
  const hash = location.hash || "";
  for (const route of routes) {
    const match = route.pattern.exec(hash);
    if (match) return { route, match };
  }
  return null;
}

async function render() {
  const found = currentRoute();
  if (!found) {
    navigate(state.userId ? (state.admin ? "#/admin/users" : "#/rooms") : "#/login");
    return;
  }
  const { route, match } = found;
  if (!route.public && !state.userId) {
    navigate("#/login");
    return;
  }
  if (route.admin && !state.admin) {
    navigate("#/rooms");
    return;
  }
  view.replaceChildren();
  for (const link of nav.querySelectorAll("a")) {
    const active =
      (link.dataset.nav === "admin" && match && route.admin) ||
      (link.dataset.nav === "rooms" && route === routes[3]) ||
      (link.dataset.nav === "devices" && route === routes[4]);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  try {
    await route.view(match);
  } catch (error) {
    view.replaceChildren(el("div", { class: "notice error", role: "alert", text: String(error) }));
  }
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

function loginView() {
  const error = notice();
  error.hidden = true;
  const user = el("input", { type: "text", id: "user", autocomplete: "username", required: true });
  const password = el("input", {
    type: "password",
    id: "password",
    autocomplete: "current-password",
    required: true,
  });
  const submit = el("button", { class: "btn primary", type: "submit", text: "Log in" });

  const form = el(
    "form",
    {
      class: "panel stack",
      onsubmit: async (event) => {
        event.preventDefault();
        setBusy(submit, true);
        try {
          const session = await api.login(user.value.trim(), password.value);
          token.set(session.access_token);
          await establish(session.user_id);
          navigate("#/admin/users");
        } catch (failure) {
          showError(error, failure);
        } finally {
          setBusy(submit, false);
        }
      },
    },
    el("label", {}, "Username", user),
    el("label", {}, "Password", password),
    submit,
    error,
  );

  view.append(
    el("section", { class: "login" }, el("h1", { text: "Administration" }), form),
  );
  user.focus();
}

/** Resolve identity and whether the account may see the admin views. */
async function establish(fallbackId) {
  const who = fallbackId ? { user_id: fallbackId } : await api.whoami();
  state.userId = who.user_id;
  try {
    await api.users("", 0);
    state.admin = true;
  } catch (error) {
    if (!(error instanceof ApiError) || (error.status !== 403 && error.status !== 404)) throw error;
    state.admin = false;
  }
  identity.textContent = who.user_id;
  identity.hidden = false;
  logoutButton.hidden = false;
  nav.hidden = false;
  for (const link of nav.querySelectorAll('[data-nav="admin"]')) link.hidden = !state.admin;
}

async function logout() {
  try {
    await api.logout();
  } catch {
    // A dead token still means a local logout.
  }
  token.clear();
  state.userId = null;
  state.admin = false;
  identity.hidden = true;
  logoutButton.hidden = true;
  nav.hidden = true;
  navigate("#/login");
}

logoutButton.addEventListener("click", logout);
unauthorised.addEventListener("expired", () => {
  state.userId = null;
  state.admin = false;
  identity.hidden = true;
  logoutButton.hidden = true;
  nav.hidden = true;
  navigate("#/login");
});
window.addEventListener("hashchange", render);

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

async function usersView(match) {
  const params = new URLSearchParams(match[1] || "");
  const q = params.get("q") || "";
  const page = Math.max(0, Number.parseInt(params.get("page") || "0", 10) || 0);
  const error = notice();
  error.hidden = true;

  const search = el("input", { type: "search", value: q, placeholder: "Filter by user id" });
  const searchForm = el(
    "form",
    {
      class: "row",
      onsubmit: (event) => {
        event.preventDefault();
        navigate(`#/admin/users?q=${encodeURIComponent(search.value.trim())}&page=0`);
      },
    },
    el("div", { class: "grow" }, search),
    el("button", { class: "btn", type: "submit", text: "Search" }),
  );

  const body = el("tbody");
  const table = el(
    "div",
    { class: "scroll" },
    el(
      "table",
      { class: "min" },
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          ...["User", "Created", "State", "Groups", "Actions"].map((head) =>
            el("th", { text: head }),
          ),
        ),
      ),
      body,
    ),
  );
  const summary = el("p", { class: "sub" });
  const pager = el("div", { class: "pager" });

  view.append(
    el("h1", { text: "Users" }),
    el(
      "p",
      { class: "sub" },
      "Accounts on this homeserver. Lock blocks login; suspend is the moderation flag.",
    ),
    searchForm,
    error,
    summary,
    table,
    pager,
  );

  let data;
  try {
    data = await api.users(q, page);
  } catch (failure) {
    showError(error, failure);
    return;
  }

  summary.textContent = `${data.total} account${data.total === 1 ? "" : "s"}${
    q ? ` matching “${q}”` : ""
  } · page ${page + 1}`;

  if (!data.users.length) {
    body.append(el("tr", {}, el("td", { colspan: "5", class: "empty", text: "No accounts." })));
  }

  for (const user of data.users) {
    const rowError = el("p");
    rowError.hidden = true;
    const act = async (fn) => {
      try {
        await fn();
        await render();
      } catch (failure) {
        showError(rowError, failure);
      }
    };
    const actions = el("div", { class: "actions" });
    const isSelf = user.user_id === state.userId;
    if (user.locked) {
      actions.append(
        el("button", {
          class: "btn small",
          type: "button",
          text: "Unlock",
          onclick: () => act(() => api.unlockUser(user.user_id)),
        }),
      );
    } else {
      actions.append(
        el("button", {
          class: "btn small",
          type: "button",
          text: "Lock",
          disabled: isSelf,
          title: isSelf ? "unlockable: admins cannot lock themselves" : "",
          onclick: () => act(() => api.lockUser(user.user_id)),
        }),
      );
    }
    if (user.suspended) {
      actions.append(
        el("button", {
          class: "btn small",
          type: "button",
          text: "Unsuspend",
          onclick: () => act(() => api.unsuspendUser(user.user_id)),
        }),
      );
    } else {
      actions.append(
        el("button", {
          class: "btn small",
          type: "button",
          text: "Suspend",
          disabled: isSelf,
          onclick: () => act(() => api.suspendUser(user.user_id)),
        }),
      );
    }

    const chips = el("div", { class: "chips" });
    if (user.admin) chips.append(el("span", { class: "chip admin", text: "admin" }));
    if (user.locked) chips.append(el("span", { class: "chip locked", text: "locked" }));
    if (user.suspended) chips.append(el("span", { class: "chip suspended", text: "suspended" }));
    if (user.deactivated) chips.append(el("span", { class: "chip", text: "deactivated" }));
    if (!chips.childElementCount) chips.append(el("span", { class: "chip", text: "active" }));

    const groups = el("div", { class: "chips" });
    for (const group of user.groups) groups.append(el("span", { class: "chip", text: group }));
    if (!groups.childElementCount) groups.append(el("span", { class: "muted", text: "—" }));

    body.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", { text: user.user_id }), rowError),
        el("td", { class: "mono", text: fmtTs(user.created_ts) }),
        el("td", {}, chips),
        el("td", {}, groups),
        el("td", {}, actions),
      ),
    );
  }

  if (page > 0) {
    pager.append(
      el("a", {
        class: "btn small",
        href: `#/admin/users?q=${encodeURIComponent(q)}&page=${page - 1}`,
        text: "← Newer",
      }),
    );
  }
  pager.append(el("span", { text: `Page ${page + 1}` }));
  if (data.has_more) {
    pager.append(
      el("a", {
        class: "btn small",
        href: `#/admin/users?q=${encodeURIComponent(q)}&page=${page + 1}`,
        text: "Older →",
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// groups + permission matrix
// ---------------------------------------------------------------------------

async function groupsView() {
  const error = notice();
  error.hidden = true;
  const list = el("div", { class: "group-list", role: "list" });
  const editor = el("section", { class: "panel" }, el("p", { class: "empty", text: "Select a group." }));

  view.append(
    el("h1", { text: "Groups" }),
    el(
      "p",
      { class: "sub" },
      "IdP and manual groups. Permissions grant API capabilities to every member.",
    ),
    error,
    el("div", { class: "groups" }, list, editor),
  );

  let data;
  try {
    data = await api.groups();
  } catch (failure) {
    showError(error, failure);
    return;
  }
  if (!data.groups.length) {
    editor.replaceChildren(el("p", { class: "empty", text: "No groups yet." }));
  }

  const newGroup = el("input", { type: "text", placeholder: "new-group-id" });
  view.append(
    el(
      "form",
      {
        class: "panel row",
        onsubmit: async (event) => {
          event.preventDefault();
          const name = newGroup.value.trim();
          if (!name) return;
          try {
            await api.putGroup(name, []);
            newGroup.value = "";
            await render();
          } catch (failure) {
            showError(error, failure);
          }
        },
      },
      el("div", { class: "grow" }, newGroup),
      el("button", { class: "btn", type: "submit", text: "Create group" }),
    ),
  );

  const select = (group) => {
    for (const item of list.querySelectorAll(".group-item")) {
      item.setAttribute("aria-pressed", String(item.dataset.group === group.group_id));
    }
    editor.replaceChildren(groupEditor(group));
  };

  for (const group of data.groups) {
    const button = el(
      "button",
      { class: "group-item", type: "button", "aria-pressed": "false" },
      el("span", { text: group.display_name }),
      el("span", { class: "who", text: `${group.provider} · ${group.members.length} member(s)` }),
    );
    button.dataset.group = group.group_id;
    button.addEventListener("click", () => select(group));
    list.append(button);
  }

  function groupEditor(group) {
    const saveError = notice();
    saveError.hidden = true;
    const boxes = new Map();
    const perms = el("div", { class: "perms" });
    for (const name of data.permissions) {
      const box = el("input", { type: "checkbox" });
      box.checked = group.permissions.includes(name);
      boxes.set(name, box);
      perms.append(el("label", { class: "perm" }, box, name));
    }

    const save = el("button", {
      class: "btn primary",
      type: "button",
      text: "Save permissions",
      onclick: async () => {
        setBusy(save, true);
        try {
          const checked = [...boxes].filter(([, box]) => box.checked).map(([name]) => name);
          await api.putGroup(group.group_id, checked, group.provider);
          await render();
        } catch (failure) {
          showError(saveError, failure);
        } finally {
          setBusy(save, false);
        }
      },
    });

    const memberError = notice();
    memberError.hidden = true;
    const memberInput = el("input", { type: "text", placeholder: "@user:example.org" });
    const addForm = el(
      "form",
      {
        class: "member-add",
        onsubmit: async (event) => {
          event.preventDefault();
          const userId = memberInput.value.trim();
          if (!userId) return;
          try {
            await api.addMember(group.group_id, userId, group.provider);
            await render();
          } catch (failure) {
            showError(memberError, failure);
          }
        },
      },
      memberInput,
      el("button", { class: "btn", type: "submit", text: "Add member" }),
    );

    const members = el("div", { class: "chips" });
    for (const userId of group.members) {
      members.append(
        el(
          "span",
          { class: "chip on" },
          userId,
          " ",
          el("button", {
            class: "btn small ghost",
            type: "button",
            text: "×",
            title: `Remove ${userId}`,
            onclick: async () => {
              try {
                await api.removeMember(group.group_id, userId, group.provider);
                await render();
              } catch (failure) {
                showError(memberError, failure);
              }
            },
          }),
        ),
      );
    }
    if (!group.members.length) members.append(el("span", { class: "muted", text: "No members." }));

    return el(
      "div",
      { class: "stack" },
      el("h2", { text: group.group_id }),
      el("p", { class: "sub", text: `provider: ${group.provider}` }),
      el("h2", { text: "Permissions" }),
      perms,
      save,
      saveError,
      el("h2", { text: "Members" }),
      members,
      addForm,
      memberError,
    );
  }
}

// ---------------------------------------------------------------------------
// rooms
// ---------------------------------------------------------------------------

async function roomsView() {
  const error = notice();
  error.hidden = true;
  const list = el("div", { class: "panel" });

  const name = el("input", { type: "text", placeholder: "Room name (optional)" });
  const createForm = el(
    "form",
    {
      class: "panel row",
      onsubmit: async (event) => {
        event.preventDefault();
        const label = name.value.trim();
        const body = { preset: "private_chat", name: label || undefined };
        try {
          const created = await api.createRoom(body);
          navigate(`#/rooms?created=${encodeURIComponent(created.room_id)}`);
        } catch (failure) {
          showError(error, failure);
        }
      },
    },
    el("div", { class: "grow" }, name),
    el("button", { class: "btn", type: "submit", text: "Create private room" }),
  );

  const alias = el("input", { type: "text", placeholder: "#alias:example.org or !id:example.org" });
  const joinForm = el(
    "form",
    {
      class: "panel row",
      onsubmit: async (event) => {
        event.preventDefault();
        const id = alias.value.trim();
        if (!id) return;
        try {
          await api.join(id);
          await render();
        } catch (failure) {
          showError(error, failure);
        }
      },
    },
    el("div", { class: "grow" }, alias),
    el("button", { class: "btn", type: "submit", text: "Join" }),
  );

  view.append(
    el("h1", { text: "Rooms" }),
    el("p", { class: "sub", text: "Joined rooms from /sync. Private rooms only via this console." }),
    error,
    createForm,
    joinForm,
  );

  let sync;
  try {
    sync = await api.sync("since=&timeout=0&filter=");
  } catch (failure) {
    showError(error, failure);
    view.append(list);
    return;
  }

  const rooms = Object.entries(sync.rooms?.join || {});
  if (!rooms.length) {
    list.append(el("p", { class: "empty", text: "No joined rooms." }));
  }
  for (const [roomId, room] of rooms) {
    const nameEvent = room.state?.events?.findLast?.((event) => event.type === "m.room.name");
    const joined = room.summary?.["m.joined_member_count"];
    list.append(
      el(
        "div",
        { class: "row", style: "padding: 8px 0; border-bottom: 1px solid var(--border)" },
        el("code", { class: "grow", text: roomId }),
        el("span", { class: "muted", text: nameEvent?.content?.name || "" }),
        el("span", { class: "chip", text: joined === undefined ? "joined" : `${joined} members` }),
      ),
    );
  }
  view.append(list);
}

// ---------------------------------------------------------------------------
// devices
// ---------------------------------------------------------------------------

async function devicesView() {
  const error = notice();
  error.hidden = true;
  const body = el("tbody");
  view.append(
    el("h1", { text: "Devices" }),
    el("p", { class: "sub", text: "Devices holding a session for this account." }),
    error,
    el(
      "div",
      { class: "panel scroll" },
      el(
        "table",
        {},
        el("thead", {}, el("tr", {}, el("th", { text: "Device" }), el("th", { text: "Name" }), el("th", { text: "Last seen" }), el("th", {}))),
        body,
      ),
    ),
  );

  let data;
  try {
    data = await api.devices();
  } catch (failure) {
    showError(error, failure);
    return;
  }
  if (!data.devices.length) {
    body.append(el("tr", {}, el("td", { colspan: "4", class: "empty", text: "No devices." })));
  }
  for (const device of data.devices) {
    body.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", { text: device.device_id })),
        el("td", { text: device.display_name || "—" }),
        el("td", { class: "mono", text: fmtTs(device.last_seen_ts) }),
        el(
          "td",
          {},
          el("button", {
            class: "btn small danger",
            type: "button",
            text: "Delete",
            onclick: async () => {
              try {
                await api.deleteDevice(device.device_id);
                await render();
              } catch (failure) {
                showError(error, failure);
              }
            },
          }),
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// boot
// ---------------------------------------------------------------------------

if (token.get()) {
  establish(null)
    .then(() => {
      if (!location.hash || location.hash === "#/login") navigate("#/admin/users");
      else render();
    })
    .catch(() => {
      token.clear();
      navigate("#/login");
    });
} else {
  navigate("#/login");
}
