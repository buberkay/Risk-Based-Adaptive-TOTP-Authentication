async function loadUser() {
    try {
        const response = await fetch("/me");
        if (response.status === 401) {
            window.location.replace("/");
            return;
        }
        if (!response.ok) {
            throw new Error("Unable to load user.");
        }
        const user = await response.json();
        document.getElementById("displayUsername").textContent =
            user.username;
        document.getElementById("accountUsername").textContent =
            user.username;
        document.getElementById("accountEmail").textContent =
            user.email || "-";
    } catch (error) {
        alert("Unable to load user information.");
    }
}
document.getElementById("logoutButton").addEventListener(
    "click",
    async () => {
        try {
            const response = await fetch("/logout", {
                method: "POST"
            });
            if (response.ok) {
                window.location.replace("/");
            } else {
                alert("Logout failed.");
            }
        } catch (error) {
            alert("Unable to connect to the server.");
        }
    }
);
loadUser();
window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
        loadUser();
    }
});