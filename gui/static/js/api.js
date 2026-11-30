export class ApiError extends Error {
    constructor(message, status, body) {
        super(message);
        this.status = status;
        this.body = body || {};
    }
    get wafDown() { return this.status === 502 && this.body.waf_down === true; }
}

let onUnauthorized = () => {};
export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }

async function request(method, path, body) {
    const options = { method, headers: {}, credentials: "same-origin" };
    if (body !== undefined) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(body);
    }

    let resp;
    try {
        resp = await fetch(path, options);
    } catch {
        throw new ApiError("Can't reach the Vigilon server. Check the gui container is running.", 0);
    }

    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401 && path !== "/api/login") onUnauthorized();
    if (!resp.ok) throw new ApiError(data.error || `Request failed (${resp.status})`, resp.status, data);
    return data;
}

export const api = {
    get: (path) => request("GET", path),
    post: (path, body = {}) => request("POST", path, body),
    patch: (path, body = {}) => request("PATCH", path, body),
    del: (path) => request("DELETE", path),

    login: (email, password) => request("POST", "/api/login", { email, password }),
    logout: () => request("POST", "/api/logout", {}),
    me: () => request("GET", "/api/me"), 
};