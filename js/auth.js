/* =========================================================
   CloudFuse Authentication & Session Manager (Multi-Tenant)
   - Uses Authorization: Bearer <token> from server.py sessions
   - Random tokens stored SHA-256 hashed on server (12h expiry)
   - Supports Demo Login, Invite-Gated Customer Signup, Email
     Verification, Password Reset, Logout, and Account Deletion.
   ========================================================= */

const CloudFuseAuth = (function () {
  const SESSION_KEY = "cloudfuse_session_v3";
  const TOKEN_KEY = "cloudfuse_bearer_v3";
  const IS_HTTP = window.location.protocol === "http:" || window.location.protocol === "https:";

  function getToken() {
    try { return localStorage.getItem(TOKEN_KEY) || ""; } catch (e) { return ""; }
  }

  function setSession(user, token) {
    try {
      if (user) localStorage.setItem(SESSION_KEY, JSON.stringify(user));
      if (token) localStorage.setItem(TOKEN_KEY, String(token));
    } catch (e) {}
  }

  function clearSession() {
    try {
      localStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem("cloudfuse_state_v4");
    } catch (e) {}
  }

  function getCurrentUser() {
    try {
      const raw = localStorage.getItem(SESSION_KEY);
      const tok = getToken();
      if (!raw || (IS_HTTP && !tok)) return null;
      return JSON.parse(raw);
    } catch (e) { return null; }
  }

  function requireAuth() {
    const user = getCurrentUser();
    if (!user) {
      window.location.href = "login.html";
      return null;
    }
    return user;
  }

  async function apiJson(path, method, payload, requireToken) {
    const headers = {};
    if (payload !== undefined && payload !== null) {
      headers["Content-Type"] = "application/json";
    }
    const tok = getToken();
    if (tok) headers["Authorization"] = "Bearer " + tok;
    try {
      const res = await fetch(path, {
        method: method || "POST",
        headers: headers,
        body: payload !== undefined && payload !== null ? JSON.stringify(payload) : undefined,
        cache: "no-store"
      });
      const json = await res.json().catch(function () { return {}; });
      if (res.status === 401 && requireToken) {
        clearSession();
        if (window.location.pathname.indexOf("login.html") === -1) {
          window.location.href = "login.html?expired=1";
        }
      }
      return { status: res.status, ok: res.ok && json.ok !== false, data: json };
    } catch (err) {
      return { status: 0, ok: false, data: { ok: false, error: "Server unreachable. Ensure python server.py is running." } };
    }
  }

  async function authFetch(path, options) {
    const opts = Object.assign({}, options || {});
    const headers = Object.assign({}, opts.headers || {});
    const tok = getToken();
    if (tok) headers["Authorization"] = "Bearer " + tok;
    opts.headers = headers;
    opts.cache = "no-store";
    const res = await fetch(path, opts);
    if (res.status === 401) {
      clearSession();
      if (window.location.pathname.indexOf("login.html") === -1) {
        window.location.href = "login.html?expired=1";
      }
    }
    return res;
  }

  async function login(email, password) {
    if (!IS_HTTP) return { ok: false, error: "Start python server.py and open http://127.0.0.1:8080/login.html." };
    const r = await apiJson("/api/auth/login", "POST", { email: email, password: password }, false);
    if (r.ok && r.data.token && r.data.user) {
      setSession(r.data.user, r.data.token);
      return { ok: true, user: r.data.user, token: r.data.token };
    }
    return { ok: false, status: r.status, error: (r.data && r.data.error) || "Sign in failed." };
  }

  async function loginDemo() {
    return await login("demo@cloudfuse.dev", "CloudFuse@2026");
  }

  async function signup(data) {
    if (!IS_HTTP) return { ok: false, error: "Start python server.py to create an account." };
    const r = await apiJson("/api/auth/signup", "POST", data, false);
    return Object.assign({ ok: r.ok, status: r.status }, r.data || {});
  }

  async function verifyEmail(token) {
    const r = await apiJson("/api/auth/verify-email", "POST", { token: token }, false);
    return Object.assign({ ok: r.ok, status: r.status }, r.data || {});
  }

  async function resendVerification(email) {
    const r = await apiJson("/api/auth/resend-verification", "POST", { email: email }, false);
    return Object.assign({ ok: r.ok, status: r.status }, r.data || {});
  }

  async function forgotPassword(email) {
    const r = await apiJson("/api/auth/forgot-password", "POST", { email: email }, false);
    return Object.assign({ ok: r.ok, status: r.status }, r.data || {});
  }

  async function resetPassword(token, newPassword) {
    const r = await apiJson("/api/auth/reset-password", "POST", { token: token, newPassword: newPassword }, false);
    return Object.assign({ ok: r.ok, status: r.status }, r.data || {});
  }

  async function deleteAccount(password) {
    const r = await apiJson("/api/account/delete", "POST", { password: password }, true);
    if (r.ok) clearSession();
    return Object.assign({ ok: r.ok, status: r.status }, r.data || {});
  }

  async function logout() {
    if (IS_HTTP && getToken()) {
      await apiJson("/api/auth/logout", "POST", {}, false);
    }
    clearSession();
    window.location.href = "index.html";
  }

  function escapeHtml(str) {
    return String(str === null || str === undefined ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  return {
    getToken: getToken,
    getCurrentUser: getCurrentUser,
    requireAuth: requireAuth,
    authFetch: authFetch,
    login: login,
    loginDemo: loginDemo,
    signup: signup,
    verifyEmail: verifyEmail,
    resendVerification: resendVerification,
    forgotPassword: forgotPassword,
    resetPassword: resetPassword,
    deleteAccount: deleteAccount,
    logout: logout,
    escapeHtml: escapeHtml
  };
})();
