// The sandbox: the model's shell commands run in a bubblewrap jail (Linux) that sees the
// system read-only, the project read-write, and nothing of your home except the toolchains
// it needs to build things. No SSH or GPG agent, no session bus, no Docker socket, no secret
// environment variables; optionally no network. The file tools (read, write, edit, ls, grep,
// find) are fenced to the project the same way. Your own `!` commands are not sandboxed.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, realpathSync } from "node:fs";
import { homedir, platform } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

// Environment names that look like credentials, plus agent sockets that hand out keys.
const SECRET_ENV = /(secret|token|passw(or)?d|api_?key|apikey|private|access_?key|credential|auth|cookie|session_?key|dsn|database_url|webhook|seed|mnemonic)/i;
const AGENT_ENV = /^(SSH_AUTH_SOCK|SSH_AGENT_PID|GPG_AGENT_INFO|DBUS_SESSION_BUS_ADDRESS|DOCKER_HOST|KRB5CCNAME|AWS_|GOOGLE_APPLICATION_CREDENTIALS|AZURE_|KUBECONFIG)/;

// Toolchains under $HOME the jail may read (so node, cargo, python, go keep working).
const READ_HOME = [".local/share/mise", ".local/bin", ".cargo/bin", ".rustup", ".bun/bin", ".nvm", ".volta", ".pyenv", ".deno", ".sdkman", "go/bin", ".gitconfig", ".config/git"];
// Package caches it may write (they hold downloads, not credentials).
const WRITE_HOME = [".npm", ".cargo/registry", ".cargo/git", "go/pkg/mod", ".bun/install/cache", ".local/share/pnpm"];

let available;
export function sandboxAvailable() {
	if (available === undefined) {
		available = platform() === "linux" && spawnSync("bwrap", ["--version"], { stdio: "ignore" }).status === 0;
		if (available) {
			// Some kernels forbid unprivileged user namespaces; find out once, not mid-task.
			available = spawnSync("bwrap", ["--ro-bind", "/", "/", "--unshare-user-try", "--", "true"], { stdio: "ignore" }).status === 0;
		}
	}
	return available;
}

const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/** The bwrap command line that runs `command` (a shell string) in the jail. */
export function jail(command, { cwd, network, cacheDir }) {
	const home = homedir();
	const a = ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--hostname", "sandbox"];
	if (!network) a.push("--unshare-net");
	a.push("--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run/user");
	for (const sock of ["/run/docker.sock", "/var/run/docker.sock", "/run/podman"]) if (existsSync(sock)) a.push("--ro-bind", "/dev/null", sock);
	a.push("--tmpfs", home);
	for (const p of READ_HOME) if (existsSync(join(home, p))) a.push("--ro-bind", join(home, p), join(home, p));
	for (const p of WRITE_HOME) if (existsSync(join(home, p))) a.push("--bind", join(home, p), join(home, p));
	mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
	a.push("--bind", cacheDir, join(home, ".cache"));
	a.push("--bind", cwd, cwd, "--chdir", cwd);
	a.push("--setenv", "OBSCURIFY_SANDBOX", "1", "--", "bash", "-c", command);
	return a.map((x, i) => (i === 0 ? x : q(x))).join(" ");
}

/** The environment the jail gets: yours, minus credentials and agent sockets. */
export function jailEnv(env) {
	const out = {};
	for (const [k, v] of Object.entries(env)) {
		if (v === undefined || SECRET_ENV.test(k) || AGENT_ENV.test(k)) continue;
		out[k] = v;
	}
	return out;
}

const inside = (root, p) => {
	const r = relative(root, p);
	return r === "" || (!r.startsWith("..") && !isAbsolute(r));
};

// The real location, following symlinks (a link in the project pointing at ~/.ssh is outside).
function real(p) {
	let cur = p;
	const rest = [];
	while (!existsSync(cur) && dirname(cur) !== cur) {
		rest.unshift(cur.slice(dirname(cur).length + 1));
		cur = dirname(cur);
	}
	try {
		return join(realpathSync(cur), ...rest);
	} catch {
		return p;
	}
}

const PATH_TOOLS = { read: "read", ls: "read", grep: "read", find: "read", write: "write", edit: "write" };

/**
 * Why a file tool call must not run, or undefined. Reads may also see pi's own docs and
 * the extra read roots; writes only the project and /tmp.
 */
export function fence(toolName, input, { cwd, readRoots = [] }) {
	const mode = PATH_TOOLS[toolName];
	if (!mode) return undefined;
	const raw = input?.path ?? (mode === "read" && toolName !== "read" ? "." : undefined);
	if (typeof raw !== "string") return undefined;
	const p = real(resolve(cwd, raw.replace(/^~(?=\/|$)/, homedir())));
	const roots = [real(cwd), "/tmp", ...(mode === "read" ? readRoots.map(real) : [])];
	if (roots.some((r) => inside(r, p))) return undefined;
	return `Blocked by the obscurify-code sandbox: ${raw} is outside this project. Tools may ${mode === "read" ? "read" : "change"} files only inside the project${mode === "read" ? "" : " and /tmp"}. The user can turn this off with /sandbox off.`;
}
