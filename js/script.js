const otpForm = document.getElementById("otpForm");
const otpCode = document.getElementById("otpCode");
const otpMessage = document.getElementById("otpMessage");
const backToLogin = document.getElementById("backToLogin");
const formHeading = document.querySelector(".form-heading h2");
let challengeToken = null;
loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    formMessage.textContent = "Verifying credentials...";
    formMessage.style.color = "#2563eb";
    try {
        const response = await fetch("/login", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                username: username.value.trim(),
                password: password.value
            })
        });
        const data = await response.json();
        if (response.ok && data.status === "success") {
            formMessage.textContent = data.message;
            formMessage.style.color = "#16a34a";
            window.location.href = "/dashboard";
        } else if (response.ok && data.status === "otp_required") {
            challengeToken = data.challenge_token;
            password.value = "";
            formMessage.textContent = "";
            otpMessage.textContent = "";
            otpCode.value = "";
            loginForm.hidden = true;
            otpForm.hidden = false;
            formHeading.textContent = "Two-step verification";
            otpCode.focus();
        } else {
            formMessage.textContent = data.detail || "Login failed.";
            formMessage.style.color = "#dc2626";
        }
    } catch (error) {
        formMessage.textContent = "Unable to connect to the server.";
        formMessage.style.color = "#dc2626";
    }
});
otpForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    otpMessage.textContent = "Verifying code...";
    otpMessage.style.color = "#2563eb";
    try {
        const response = await fetch("/verify-otp", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                challenge_token: challengeToken,
                code: otpCode.value.trim()
            })
        });
        const data = await response.json();
        if (response.ok) {
            otpMessage.textContent = data.message;
            otpMessage.style.color = "#16a34a";
            challengeToken = null;
            window.location.href = "/dashboard";
        } else {
            otpMessage.textContent = data.detail;
            otpMessage.style.color = "#dc2626";
        }
    } catch (error) {
        otpMessage.textContent = "Unable to connect to the server.";
        otpMessage.style.color = "#dc2626";
    }
});
backToLogin.addEventListener("click", () => {
    challengeToken = null;
    otpCode.value = "";
    otpCode.disabled = false;
    otpMessage.textContent = "";
    formMessage.textContent = "";
    otpForm.querySelector(
        'button[type="submit"]'
    ).disabled = false;
    otpForm.hidden = true;
    loginForm.hidden = false;
    formHeading.textContent = "Sign in to your account";
});