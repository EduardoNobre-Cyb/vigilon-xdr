(function () {
    const role = localStorage.getItem("user_role") || "";
    window.IS_TENANT = role === "user";
    window.IS_ADMIN = role === "admin";

    document.addEventListener("DOMContentLoaded", () => {
        if (window.IS_TENANT) {
            document.querySelectorAll(".staff-only").forEach((el) => { el.style.display = "none"; });
        }
        if (!window.IS_ADMIN) {
            document.querySelectorAll(".admin-only").forEach((el) => { el.style.display = "none"; });
        }
    });
})();
