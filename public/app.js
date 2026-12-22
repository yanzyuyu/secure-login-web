const authView = document.getElementById("auth-view");
const profileView = document.getElementById("profile-view");
const authTitle = document.getElementById("auth-title");
const tabLogin = document.getElementById("tab-login");
const tabRegister = document.getElementById("tab-register");
const authForm = document.getElementById("auth-form");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");
const statusMsg = document.getElementById("status-msg");
const submitBtn = document.getElementById("submit-btn");
const profileUsername = document.getElementById("profile-username");
const logoutBtn = document.getElementById("logout-btn");

let mode = "login";

const setStatus = (message) => {
  statusMsg.textContent = message;
  statusMsg.hidden = !message;
};

const showProfile = (username) => {
  profileUsername.textContent = username;
  authView.hidden = true;
  profileView.hidden = false;
  setStatus("");
};

const showAuth = () => {
  profileView.hidden = true;
  authView.hidden = false;
  passwordInput.value = "";
};

const setMode = (nextMode) => {
  mode = nextMode;
  const isLogin = mode === "login";
  tabLogin.classList.toggle("active", isLogin);
  tabRegister.classList.toggle("active", !isLogin);
  tabLogin.setAttribute("aria-selected", String(isLogin));
  tabRegister.setAttribute("aria-selected", String(!isLogin));
  authTitle.textContent = isLogin ? "Masuk" : "Daftar";
  submitBtn.textContent = isLogin ? "Masuk" : "Buat Akun";
  passwordInput.autocomplete = isLogin ? "current-password" : "new-password";
  setStatus("");
};

const apiRequest = async (path, options = {}) => {
  const response = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
    signal: AbortSignal.timeout(8000)
  });
  const payload = await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, payload };
};

tabLogin.addEventListener("click", () => setMode("login"));
tabRegister.addEventListener("click", () => setMode("register"));

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setStatus("");
  const username = usernameInput.value.trim();
  const password = passwordInput.value;

  if (username.length < 3 || password.length < 8) {
    setStatus("Username minimal 3 karakter dan password minimal 8 karakter.");
    return;
  }

  submitBtn.disabled = true;
  try {
    const endpoint = mode === "login" ? "/api/login" : "/api/register";
    const result = await apiRequest(endpoint, {
      method: "POST",
      body: JSON.stringify({ username, password })
    });
    if (!result.ok) {
      setStatus(result.payload.error ?? "Permintaan gagal.");
      return;
    }
    showProfile(result.payload.username);
  } catch {
    setStatus("Koneksi ke server gagal.");
  } finally {
    submitBtn.disabled = false;
  }
});

logoutBtn.addEventListener("click", async () => {
  try {
    await apiRequest("/api/logout", { method: "POST" });
  } finally {
    showAuth();
  }
});

apiRequest("/api/me")
  .then((result) => {
    if (result.ok && result.payload.username) showProfile(result.payload.username);
  })
  .catch(() => {});
