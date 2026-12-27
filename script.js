const API_URL = "https://punithshetty26.pythonanywhere.com";

const apkInput = document.getElementById("apkInput");
const fileName = document.getElementById("fileName");
const analyzeBtn = document.getElementById("analyzeBtn");
const result = document.getElementById("result");
const scannerLoader = document.getElementById("scannerLoader");
const scanStatusText = document.getElementById("scanStatusText");
const progressBarFill = document.getElementById("progressBarFill");

let selectedFile = null;
let scanCount = 0;
let pendingEmail = localStorage.getItem("pending_verify_email") || "";

// Open & Close Auth Modal (global functions for onclick)
function openAuth(type) {
  const modal = document.getElementById("authModal");
  const titleEl = document.getElementById("authTitle");
  const formEl = document.getElementById("authForm");
  const otpSection = document.getElementById("otpSection");
  const otpInput = document.getElementById("otpInput");
  const mobileInput = document.getElementById("authMobile");

  if (!modal) return;

  const isRegister =
    type.toLowerCase().includes("sign") ||
    type.toLowerCase().includes("register");

  if (titleEl) titleEl.textContent = type;
  if (formEl) formEl.style.display = "block";
  if (otpSection) otpSection.style.display = "none";
  if (otpInput) otpInput.value = "";

  if (mobileInput) {
    mobileInput.style.display = isRegister ? "block" : "none";
    mobileInput.required = isRegister;
  }

  // Modal open madidaga submit button reset
  const submitBtn = formEl?.querySelector('button[type="submit"]') || formEl?.querySelector("button");
  if (submitBtn) {
    submitBtn.disabled = false;
    submitBtn.style.opacity = "1";
    submitBtn.style.pointerEvents = "auto";
    submitBtn.style.cursor = "pointer";
  }

  modal.classList.add("show");
}

function closeAuth() {
  const modal = document.getElementById("authModal");
  if (modal) modal.classList.remove("show");
}

// File Selection
if (apkInput) {
  apkInput.addEventListener("change", function () {
    const file = this.files[0];

    selectedFile = null;
    if (analyzeBtn) analyzeBtn.disabled = true;
    if (result) result.innerHTML = "";

    if (!file) {
      if (fileName) fileName.textContent = "No file selected";
      return;
    }

    if (!file.name.toLowerCase().endsWith(".apk")) {
      if (fileName) fileName.textContent = "Please select an APK file.";
      return;
    }

    if (file.size > 100 * 1024 * 1024) {
      if (fileName) fileName.textContent = "File must be under 100 MB.";
      return;
    }

    selectedFile = file;
    if (fileName) fileName.textContent = "Selected: " + file.name;
    if (analyzeBtn) analyzeBtn.disabled = false;
  });
}

// APK Scan with Radar Loading Animation
if (analyzeBtn) {
  analyzeBtn.addEventListener("click", async function () {
    if (!selectedFile) return;

    analyzeBtn.disabled = true;
    analyzeBtn.textContent = "Scanning...";
    if (result) result.innerHTML = "";
    if (progressBarFill) progressBarFill.style.width = "0%";
    if (scannerLoader) scannerLoader.classList.add("active");

    const steps = [
      { text: "Uploading APK to Shield Box...", width: "25%" },
      { text: "Inspecting AndroidManifest.xml...", width: "55%" },
      { text: "Scanning for suspicious patterns...", width: "80%" },
      { text: "Generating Security Report...", width: "95%" }
    ];

    let stepIndex = 0;
    if (scanStatusText) scanStatusText.textContent = steps[0].text;
    if (progressBarFill) progressBarFill.style.width = steps[0].width;

    const progressTimer = setInterval(() => {
      stepIndex++;
      if (stepIndex < steps.length) {
        if (scanStatusText) scanStatusText.textContent = steps[stepIndex].text;
        if (progressBarFill) progressBarFill.style.width = steps[stepIndex].width;
      }
    }, 450);

    const formData = new FormData();
    formData.append("file", selectedFile);

    try {
      const response = await fetch(`${API_URL}/scan`, {
        method: "POST",
        credentials: "include",
        body: formData
      });

      const data = await response.json();
      await new Promise((resolve) => setTimeout(resolve, 1400));

      clearInterval(progressTimer);
      if (progressBarFill) progressBarFill.style.width = "100%";
      if (scannerLoader) scannerLoader.classList.remove("active");

      if (!response.ok) {
        if (result) {
          result.innerHTML = `<div class="report-card risk-high"><strong>Error:</strong> ${data.error || "Scan failed."}</div>`;
        }
        return;
      }

      scanCount++;
      const scanCountEl = document.getElementById("scanCount");
      if (scanCountEl) {
        scanCountEl.textContent = String(scanCount).padStart(2, "0");
      }

      const threatEl = document.getElementById("threatStatus");
      if (threatEl) threatEl.textContent = data.risk_level;

      let riskClass = "risk-low";
      let badgeClass = "badge-low";
      if (data.risk_level === "High Risk") {
        riskClass = "risk-high";
        badgeClass = "badge-high";
      } else if (data.risk_level === "Medium Risk") {
        riskClass = "risk-medium";
        badgeClass = "badge-medium";
      }

      const findingsList = (data.findings || [])
        .map((item) => `<li>${item}</li>`)
        .join("");

      if (result) {
        result.innerHTML = `
          <div class="report-card ${riskClass}">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
              <strong>Security Report</strong>
              <span class="risk-badge ${badgeClass}">${data.risk_level}</span>
            </div>
            <p><strong>File:</strong> ${data.filename}</p>
            <p><strong>Size:</strong> ${data.file_size_mb} MB</p>
            <p><strong>AndroidManifest.xml:</strong> ${data.has_manifest ? "Found" : "Missing"}</p>
            <p><strong>Archive Entries:</strong> ${data.entry_count}</p>
            <p style="margin-top:8px;"><strong>Findings:</strong></p>
            <ul style="margin-left:18px;">${findingsList}</ul>
          </div>
        `;
      }

      loadScanHistory();
    } catch (err) {
      clearInterval(progressTimer);
      if (scannerLoader) scannerLoader.classList.remove("active");
      if (result) {
        result.innerHTML = `<div class="report-card risk-high"><strong>Notice:</strong> Network error or server unavailable. Please try again.</div>`;
      }
    } finally {
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = "Analyze APK";
    }
  });
}

// Auth Form Submit (Register & Login)
const authForm = document.getElementById("authForm");
if (authForm) {
  authForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    const type = (document.getElementById("authTitle")?.textContent || "").toLowerCase();
    const isRegister = type.includes("sign") || type.includes("register");
    const endpoint = isRegister ? "/api/register" : "/api/login";

    const mobile = (document.getElementById("authMobile")?.value || "").trim();
    const email = (document.getElementById("authEmail")?.value || "").trim();
    const password = document.getElementById("authPassword")?.value || "";

    const payload = isRegister ? { mobile, email, password } : { email, password };

    const submitBtn = authForm.querySelector('button[type="submit"]') || authForm.querySelector("button");
    const originalBtnText = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.style.opacity = "0.5";
      submitBtn.style.pointerEvents = "none";
      submitBtn.style.cursor = "not-allowed";
      submitBtn.textContent = "Please wait... (Connecting to server)";
    }

    try {
      const response = await fetch(`${API_URL}${endpoint}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await response.json();

      if (!response.ok) {
        alert(data.error || "Something went wrong.");
        return;
      }

      if (isRegister && data.require_otp) {
        pendingEmail = email;
        localStorage.setItem("pending_verify_email", email);
        authForm.style.display = "none";
        const otpSection = document.getElementById("otpSection");
        const otpMessage = document.getElementById("otpMessage");
        if (otpSection) otpSection.style.display = "block";
        if (otpMessage) otpMessage.textContent = data.message || "Enter the 6-digit OTP.";
      } else {
        alert(data.message || "Login successful!");
        closeAuth();
        loadUserProfile();
        loadScanHistory();
      }
    } catch (err) {
      alert("Network error or server unavailable. Please try again.");
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.style.opacity = "1";
        submitBtn.style.pointerEvents = "auto";
        submitBtn.style.cursor = "pointer";
        submitBtn.textContent = originalBtnText;
      }
    }
  });
}

// Verify OTP
const verifyOtpBtn = document.getElementById("verifyOtpBtn");
if (verifyOtpBtn) {
  verifyOtpBtn.addEventListener("click", async function () {
    const otp = (document.getElementById("otpInput")?.value || "").trim();
    if (!otp) {
      alert("Please enter the 6-digit OTP.");
      return;
    }

    try {
      const response = await fetch(`${API_URL}/api/verify-otp`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: pendingEmail, otp })
      });
      const data = await response.json();

      if (!response.ok) {
        alert(data.error || "Invalid OTP.");
        return;
      }

      localStorage.removeItem("pending_verify_email");
      pendingEmail = "";

      alert(data.message || "Account verified! Please login.");
      openAuth("Login");
    } catch (err) {
      alert("Failed to verify OTP.");
    }
  });
}

// Feature Card Navigation
const featureCards = document.querySelectorAll(".features-list .feature");
const cardMessages = [
  "Real-Time Analysis: Upload any .apk file to inspect its structure and suspicious names.",
  "Advanced Protection: Detects missing manifests, dummy sizes, and suspicious keywords.",
  "Detailed Reports: Login first and scan an APK to view High / Medium / Low Risk reports.",
  "Secure Platform: Protected with OTP verification and session-based authentication."
];

featureCards.forEach((card, index) => {
  card.style.cursor = "pointer";
  card.addEventListener("click", () => {
    alert(cardMessages[index] || "SHIELD BOX Feature");
    const target = document.getElementById("analyze");
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  });
});

// Load Scan History
async function loadScanHistory() {
  const tbody = document.getElementById("historyTableBody");
  if (!tbody) return;

  try {
    const res = await fetch(`${API_URL}/history`, {
      method: "GET",
      credentials: "include"
    });

    if (res.status === 401) {
      tbody.innerHTML = `<tr><td colspan="5" style="padding:16px; text-align:center; color:#94a3b8;">Login to view your scan history.</td></tr>`;
      return;
    }

    const data = await res.json();
    const list = data.history || [];

    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="padding:16px; text-align:center; color:#94a3b8;">No scans yet. Upload an APK to get started!</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((item, idx) => {
        const risk = (item.risk_level || "LOW RISK").toUpperCase();
        let badgeColor = "#10b981";
        if (risk.includes("HIGH")) badgeColor = "#ef4444";
        else if (risk.includes("MEDIUM")) badgeColor = "#f59e0b";

        return `
          <tr style="border-bottom: 1px solid rgba(148, 163, 184, 0.12);">
            <td style="padding: 10px 12px;">${idx + 1}</td>
            <td style="padding: 10px 12px; font-weight: 500;">${item.filename}</td>
            <td style="padding: 10px 12px;">${item.file_size || "-"}</td>
            <td style="padding: 10px 12px;">
              <span style="background: ${badgeColor}22; color: ${badgeColor}; border: 1px solid ${badgeColor}55; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;">
                ${risk}
              </span>
            </td>
            <td style="padding: 10px 12px; color: #94a3b8;">${item.created_at || "-"}</td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" style="padding:16px; text-align:center; color:#f87171;">Failed to load history.</td></tr>`;
  }
}

// Load User Profile
async function loadUserProfile() {
  const authButtons = document.getElementById("authButtons");
  const profileMenu = document.getElementById("userProfileMenu");
  if (!authButtons || !profileMenu) return;

  try {
    const res = await fetch(`${API_URL}/api/profile`, {
      method: "GET",
      credentials: "include"
    });
    const data = await res.json();

    if (data.logged_in) {
      authButtons.style.display = "none";
      profileMenu.style.display = "block";

      const email = data.email || "User";
      const avatar = document.getElementById("profileAvatar");
      const shortEmail = document.getElementById("profileShortEmail");
      const fullEmail = document.getElementById("profileEmail");
      const mobileEl = document.getElementById("profileMobile");
      const badgeEl = document.getElementById("profileBadge");

      if (avatar) avatar.textContent = email.charAt(0).toUpperCase();
      if (shortEmail) shortEmail.textContent = email.split("@")[0];
      if (fullEmail) fullEmail.textContent = email;
      if (mobileEl) {
        mobileEl.textContent = data.mobile ? `+91 ${data.mobile}` : "No mobile added";
      }
      if (badgeEl) {
        badgeEl.textContent = data.is_verified ? "Verified" : "Unverified";
      }
    } else {
      authButtons.style.display = "flex";
      profileMenu.style.display = "none";
    }
  } catch (err) {
    authButtons.style.display = "flex";
    profileMenu.style.display = "none";
  }
}

// Profile Dropdown Toggle
const profileToggleBtn = document.getElementById("profileToggleBtn");
if (profileToggleBtn) {
  profileToggleBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const dropdown = document.getElementById("profileDropdown");
    if (dropdown) {
      dropdown.style.display = dropdown.style.display === "block" ? "none" : "block";
    }
  });
}

document.addEventListener("click", () => {
  const dropdown = document.getElementById("profileDropdown");
  if (dropdown) dropdown.style.display = "none";
});

// Logout
const logoutBtn = document.getElementById("logoutBtn");
if (logoutBtn) {
  logoutBtn.addEventListener("click", async () => {
    await fetch(`${API_URL}/api/logout`, {
      method: "POST",
      credentials: "include"
    });
    localStorage.removeItem("shieldbox_user");
    window.location.reload();
  });
}

// History Refresh Button
const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
if (refreshHistoryBtn) {
  refreshHistoryBtn.addEventListener("click", loadScanHistory);
}

// Initialize on Page Load
document.addEventListener("DOMContentLoaded", () => {
  loadUserProfile();
  loadScanHistory();

  // If user switched to Gmail for OTP and page reloaded, keep OTP box open
  if (pendingEmail) {
    const modal = document.getElementById("authModal");
    const formEl = document.getElementById("authForm");
    const otpSection = document.getElementById("otpSection");
    const otpMessage = document.getElementById("otpMessage");
    if (modal && formEl && otpSection) {
      formEl.style.display = "none";
      otpSection.style.display = "block";
      if (otpMessage) otpMessage.textContent = `Enter the 6-digit OTP sent to ${pendingEmail}`;
      modal.classList.add("show");
    }
  }

  console.log("SHIELD BOX frontend loaded successfully.");
});
