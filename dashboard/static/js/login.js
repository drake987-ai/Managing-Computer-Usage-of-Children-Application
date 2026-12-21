(() => {
  const form = document.getElementById("login-form");
  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = document.getElementById("login-error");
    const btn = document.getElementById("login-btn");
    const totpWrap = document.getElementById("totp-wrap");
    const totpInput = document.getElementById("totp_code");
    err.textContent = "";
    btn.disabled = true;
    try {
      const body = new URLSearchParams();
      body.set("email", document.getElementById("email").value.trim());
      body.set("password", document.getElementById("password").value);
      const code = totpInput.value.trim();
      if (code) body.set("totp_code", code);
      const res = await fetch("/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (data.totp_required) {
          totpWrap.classList.remove("hidden");
          totpInput.focus();
        }
        err.textContent = data.detail || "Đăng nhập thất bại.";
        return;
      }
      window.location.href = "/dashboard";
    } catch (_ex) {
      err.textContent = "Không kết nối được tới máy chủ.";
    } finally {
      btn.disabled = false;
    }
  });
})();
