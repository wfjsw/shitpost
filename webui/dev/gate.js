// Test harness: put a token into this tab's sessionStorage and open a console
// route inside the iframe. `/ui/dev/gate.html?token=…&target=%23/admin/users`.
const params = new URLSearchParams(location.search);
const token = params.get("token");
if (token) sessionStorage.setItem("shitpost.token", token);
const target = params.get("target") || "#/admin/users";
document.getElementById("frame").src = `/ui/${target}`;
