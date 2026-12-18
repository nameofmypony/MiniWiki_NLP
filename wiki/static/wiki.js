const element = id => document.getElementById(id);
let token = sessionStorage.getItem("miniwiki-token");
let selectedPage = null;
let editing = false;

function notice(text, error = false) {
  const message = element("notice");
  message.textContent = text;
  message.classList.toggle("error", error);
  message.hidden = !text;
}

function showSession(user = null) {
  const canEdit = user && user.role !== "reader";
  const isAdmin = user && user.role === "admin";
  element("identity").textContent = user ? `${user.username} (${user.role})` : "";
  element("login").hidden = Boolean(user);
  element("workspace").hidden = !user;
  element("logout").hidden = !user;
  element("new-page").hidden = !canEdit;
  element("page-actions").hidden = !canEdit;
  element("export").hidden = !isAdmin;
  element("users").hidden = !isAdmin;
}

function clearSession() {
  token = null;
  sessionStorage.removeItem("miniwiki-token");
  selectedPage = null;
  for (const id of ["editor-form", "user-form", "search-form"]) {
    element(id).reset();
  }
  for (const id of ["tree", "results", "page-content", "preview-content"]) {
    element(id).replaceChildren();
  }
  element("article").hidden = true;
  element("editor").hidden = true;
  showSession();
}

async function api(url, method = "GET", data = null) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (data !== null) headers["Content-Type"] = "application/json";
  const body = data === null ? null : JSON.stringify(data);
  const response = await fetch(url, {method, headers, body});
  if (!response.ok) {
    if (response.status === 401 && token) clearSession();
    const {detail} = await response.json();
    const error = Array.isArray(detail) ? detail.map(item => item.msg).join("; ") : detail;
    throw new Error(error || `HTTP ${response.status}`);
  }
  if (response.status === 204) return null;
  return url === "/api/export" ? response.blob() : response.json();
}

function run(action) {
  return async event => {
    if (event) event.preventDefault();
    notice("");
    try {
      await action();
    } catch (error) {
      notice(error.message, true);
    }
  };
}

function pageLink(page, label) {
  const link = document.createElement("a");
  link.href = "#";
  link.textContent = label;
  link.onclick = run(() => openPage(page.path));
  return link;
}

function treeList(nodes) {
  const list = document.createElement("ul");
  for (const node of nodes) {
    const item = document.createElement("li");
    item.append(node.page ? pageLink(node.page, node.page.title) : node.name);
    if (node.children.length) item.append(treeList(node.children));
    list.append(item);
  }
  return list;
}

async function search() {
  const query = new URLSearchParams(new FormData(element("search-form")));
  const pages = await api(`/api/pages?${query}`);
  const list = document.createElement("ul");
  for (const page of pages) {
    const item = document.createElement("li");
    item.append(pageLink(page, `${page.title} (${page.path})`));
    list.append(item);
  }
  element("results").replaceChildren(pages.length ? list : "Страниц не найдено");
}

async function refreshNavigation() {
  const nodes = await api("/api/tree");
  element("tree").replaceChildren(nodes.length ? treeList(nodes) : "Пока нет страниц");
  await search();
}

function showPage(page) {
  selectedPage = page;
  element("page-title").textContent = page.title;
  element("page-path").textContent = page.path;
  element("page-tags").textContent = page.tags.length ? `Теги: ${page.tags.join(", ")}` : "";
  // Only the HTML sanitized by the API is inserted as markup.
  element("page-content").innerHTML = page.html;
  element("article").hidden = false;
  element("editor").hidden = true;
}

async function openPage(path) {
  showPage(await api("/api/pages" + path));
}

function showEditor(page = null) {
  editing = Boolean(page);
  const form = element("editor-form").elements;
  form.path.readOnly = editing;
  form.path.value = page?.path ?? "";
  form.title.value = page?.title ?? "";
  form.tags.value = page?.tags.join(", ") ?? "";
  form.content.value = page?.content ?? "";
  element("editor-title").textContent = editing ? "Редактирование" : "Новая страница";
  element("preview-content").replaceChildren();
  element("editor").hidden = false;
  element("article").hidden = true;
  (editing ? form.title : form.path).focus();
}

element("login-form").onsubmit = run(async () => {
  const form = element("login-form");
  const session = await api("/api/login", "POST", Object.fromEntries(new FormData(form)));
  token = session.token;
  sessionStorage.setItem("miniwiki-token", token);
  form.reset();
  showSession(session);
  await refreshNavigation();
});

element("logout").onclick = run(async () => {
  await api("/api/logout", "POST");
  clearSession();
});

element("new-page").onclick = run(() => showEditor());
element("edit").onclick = run(() => showEditor(selectedPage));
element("cancel").onclick = run(() => {
  element("editor").hidden = true;
  element("article").hidden = !selectedPage;
});
element("search-form").onsubmit = run(search);

element("preview").onclick = run(async () => {
  const content = element("editor-form").elements.content.value;
  const preview = await api("/api/preview", "POST", {content});
  element("preview-content").innerHTML = preview.html;
});

element("editor-form").onsubmit = run(async () => {
  const values = element("editor-form").elements;
  const data = {
    title: values.title.value,
    content: values.content.value,
    tags: values.tags.value.split(",").map(tag => tag.trim()).filter(Boolean),
  };
  const path = values.path.value.trim();
  if (!editing) data.path = path;
  const page = await api(editing ? `/api/pages${path}` : "/api/pages", editing ? "PUT" : "POST", data);
  showPage(page);
  await refreshNavigation();
  notice("Страница сохранена");
});

element("delete").onclick = run(async () => {
  if (!window.confirm(`Удалить страницу ${selectedPage.path}?`)) return;
  await api("/api/pages" + selectedPage.path, "DELETE");
  selectedPage = null;
  element("article").hidden = true;
  await refreshNavigation();
  notice("Страница удалена");
});

element("user-form").onsubmit = run(async () => {
  const form = element("user-form");
  const user = await api("/api/users", "POST", Object.fromEntries(new FormData(form)));
  form.reset();
  notice(`Создан пользователь ${user.username} (${user.role})`);
});

element("export").onclick = run(async () => {
  const zip = await api("/api/export");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(zip);
  link.download = "miniwiki.zip";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

if (token) run(async () => {
  showSession(await api("/api/me"));
  await refreshNavigation();
})();
