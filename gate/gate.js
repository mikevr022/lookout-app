// gate/crypto.ts
var WrongPassword = class extends Error {
	constructor() {
		super("That password does not open this lock.");
		this.name = "WrongPassword";
	}
};
var RSA = {
	name: "RSA-OAEP",
	hash: "SHA-256"
};
var te = new TextEncoder();
/** Web Crypto wants a BufferSource; newer TypeScript is strict about which buffer backs a view. */
var src = (bytes) => bytes;
function toB64(bytes) {
	let s = "";
	for (let i = 0; i < bytes.length; i += 32768) s += String.fromCharCode(...bytes.subarray(i, i + 32768));
	return btoa(s);
}
function fromB64(text) {
	const s = atob(text);
	const out = new Uint8Array(s.length);
	for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
	return out;
}
/**
* The same password typed slightly differently still opens the lock: Unicode look-alikes are
* folded, and spaces at the ends or doubled between words are ignored. Case matters.
*/
function normalizePassword(password) {
	return password.normalize("NFKC").trim().replace(/\s+/g, " ");
}
/** Binds every ciphertext to its purpose and its lock, so pieces cannot be swapped around. */
function aad(what, keyId) {
	return src(te.encode(`lookout-gate/v1/${what}/${keyId}`));
}
async function wrappingKey(password, kdf) {
	const material = await crypto.subtle.importKey("raw", src(te.encode(normalizePassword(password))), "PBKDF2", false, ["deriveKey"]);
	return crypto.subtle.deriveKey({
		name: "PBKDF2",
		hash: "SHA-256",
		salt: src(fromB64(kdf.salt)),
		iterations: kdf.iterations
	}, material, {
		name: "AES-GCM",
		length: 256
	}, false, ["encrypt", "decrypt"]);
}
/** Returns the site's private key (PKCS#8 bytes), or throws WrongPassword. */
async function openLock(lock, password) {
	const key = await wrappingKey(password, lock.kdf);
	try {
		const plain = await crypto.subtle.decrypt({
			name: "AES-GCM",
			iv: src(fromB64(lock.privateKey.iv)),
			additionalData: aad("private-key", lock.keyId)
		}, key, src(fromB64(lock.privateKey.data)));
		return new Uint8Array(plain);
	} catch {
		throw new WrongPassword();
	}
}
/** Decrypts one build with the site's private key. Throws if either piece does not belong to it. */
async function unseal(pkcs8, keyId, key, body) {
	const privateKey = await crypto.subtle.importKey("pkcs8", src(pkcs8), RSA, false, ["decrypt"]);
	const raw = await crypto.subtle.decrypt(RSA, privateKey, src(fromB64(key)));
	const contentKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
	const plain = await crypto.subtle.decrypt({
		name: "AES-GCM",
		iv: src(body.subarray(0, 12)),
		additionalData: aad("payload", keyId)
	}, contentKey, src(body.subarray(12)));
	return new Uint8Array(plain);
}
async function pipe(bytes, through) {
	const stream = new Blob([src(bytes)]).stream().pipeThrough(through);
	return new Uint8Array(await new Response(stream).arrayBuffer());
}
var gunzip = (bytes) => pipe(bytes, new DecompressionStream("gzip"));
// gate/payload.ts
/**
* Prepares one app script to run from memory instead of from its file.
* A script loaded from a blob has no folder, so everything it reaches for by relative path is
* rewritten to a full address: its own location (import.meta.url) and each script it imports.
* @param urlOf   address of another script: a blob for app scripts, the real URL for public ones
* @param selfUrl where this script would have lived, e.g. https://host/site/assets/index-abc.js
*/
function linkModule(code, files, urlOf, selfUrl) {
	let out = code.split("import.meta.resolve").join("(void 0)").split("import.meta.url").join(JSON.stringify(selfUrl));
	for (const f of files) {
		const target = JSON.stringify(urlOf(f));
		for (const q of [
			"\"",
			"'",
			"`"
		]) out = out.split(`${q}./${f}${q}`).join(target);
	}
	return out;
}
// gate/loader.ts
/**
* Password gate: the script behind the lock screen (gate/lock.html).
*
* It asks for the password, opens the site's private key with it, decrypts this build's bundle
* and starts the app in place of the lock screen. A device that has been unlocked once keeps
* the opened key, so the password is asked only the first time.
*
* To lock a device again, open the site with ?lock at the end of the address.
* This file is published in the open by design: it holds no secret.
*/
var STORE = "lookout.gate.";
var el = (id) => document.getElementById(id);
function show(state, message) {
	document.body.dataset.gate = state;
	if (state !== "busy") el("lk-form").classList.add("was-asked");
	const err = el("lk-err");
	err.textContent = message ?? "";
	el("lk-go").disabled = state !== "ask";
	el("lk-go").textContent = state === "busy" ? "Opening" : "Open Lookout";
	el("lk-pass").disabled = state === "stuck";
}
function keptKey(keyId) {
	for (const store of [localStorage, sessionStorage]) try {
		const hit = store.getItem(STORE + keyId);
		if (hit) return fromB64(hit);
	} catch {}
	return null;
}
function forgetKeys() {
	for (const store of [localStorage, sessionStorage]) try {
		for (let i = store.length - 1; i >= 0; i--) {
			const k = store.key(i);
			if (k?.startsWith(STORE)) store.removeItem(k);
		}
	} catch {}
}
function keepKey(keyId, pkcs8, onDevice) {
	forgetKeys();
	try {
		(onDevice ? localStorage : sessionStorage).setItem(STORE + keyId, toB64(pkcs8));
	} catch {}
}
/** The bundle could not be downloaded. Not the same as a key that does not fit. */
var DownloadFailed = class extends Error {};
async function fetchBundle(site, pkcs8) {
	let sealed;
	try {
		const res = await fetch(`./gate/${site.payload.file}`);
		if (!res.ok) throw new Error(`HTTP ${res.status}`);
		sealed = new Uint8Array(await res.arrayBuffer());
	} catch (err) {
		throw new DownloadFailed(String(err));
	}
	const plain = await gunzip(await unseal(pkcs8, site.keyId, site.payload.key, sealed));
	return JSON.parse(new TextDecoder().decode(plain));
}
function sheetLoaded(link) {
	return new Promise((resolve) => {
		link.addEventListener("load", () => resolve(), { once: true });
		link.addEventListener("error", () => resolve(), { once: true });
		window.setTimeout(resolve, 8e3);
	});
}
/** Swaps the lock screen for the app and runs it. */
async function start(bundle) {
	const assetsUrl = new URL(bundle.assets, document.baseURI).href;
	const waits = bundle.links.map((file) => {
		const link = document.createElement("link");
		link.rel = "stylesheet";
		link.href = assetsUrl + file;
		document.head.append(link);
		return sheetLoaded(link);
	});
	const style = document.createElement("style");
	style.textContent = bundle.css;
	document.head.append(style);
	await Promise.all(waits);
	document.getElementById("lk-style")?.remove();
	delete document.body.dataset.gate;
	document.body.innerHTML = bundle.body;
	const made = /* @__PURE__ */ new Map();
	const urlOf = (file) => made.get(file) ?? assetsUrl + file;
	for (const m of bundle.modules) {
		const code = linkModule(m.code, bundle.files, urlOf, assetsUrl + m.name);
		made.set(m.name, URL.createObjectURL(new Blob([code], { type: "text/javascript" })));
	}
	const entry = bundle.modules[bundle.modules.length - 1];
	await import(made.get(entry.name));
}
async function main() {
	const form = el("lk-form");
	const pass = el("lk-pass");
	const showBtn = el("lk-show");
	showBtn.addEventListener("click", () => {
		const reveal = pass.type === "password";
		pass.type = reveal ? "text" : "password";
		showBtn.textContent = reveal ? "Hide" : "Show";
		showBtn.setAttribute("aria-pressed", String(reveal));
		pass.focus();
	});
	if (!globalThis.crypto?.subtle || typeof DecompressionStream === "undefined") {
		show("stuck", "This browser cannot open Lookout. Update it, or use a current Safari or Chrome.");
		return;
	}
	const params = new URLSearchParams(location.search);
	if (params.has("lock")) {
		forgetKeys();
		params.delete("lock");
		const q = params.toString();
		history.replaceState(null, "", location.pathname + (q ? `?${q}` : "") + location.hash);
	}
	let site;
	try {
		const res = await fetch("./gate/site.json", { cache: "no-store" });
		if (!res.ok) throw new Error(`site.json: HTTP ${res.status}`);
		site = await res.json();
	} catch (err) {
		console.error("[gate]", err);
		show("stuck", "Lookout could not load. Check your connection, then reload this page.");
		return;
	}
	const open = async (pkcs8, remember) => {
		const bundle = await fetchBundle(site, pkcs8);
		remember?.();
		await start(bundle);
	};
	const kept = keptKey(site.keyId);
	if (kept) {
		show("busy");
		try {
			await open(kept, null);
			return;
		} catch (err) {
			if (!document.getElementById("lk-form")) throw err;
			console.warn("[gate] the kept key did not open this build:", err);
			if (err instanceof DownloadFailed) {
				show("stuck", "Lookout could not load. Check your connection, then reload this page.");
				return;
			}
			forgetKeys();
		}
	}
	show("ask");
	pass.focus();
	form.addEventListener("submit", (ev) => {
		ev.preventDefault();
		if (!pass.value.trim()) return;
		show("busy");
		const onDevice = el("lk-keep").checked;
		(async () => {
			let pkcs8;
			try {
				pkcs8 = await openLock(site, pass.value);
			} catch (err) {
				if (!(err instanceof WrongPassword)) console.error("[gate]", err);
				show("ask", err instanceof WrongPassword ? "That password did not open Lookout. Check it and try again." : "Something went wrong opening the lock. Reload this page and try again.");
				pass.select();
				return;
			}
			try {
				await open(pkcs8, () => keepKey(site.keyId, pkcs8, onDevice));
			} catch (err) {
				console.error("[gate]", err);
				if (document.getElementById("lk-form")) show("ask", "The password is right, but the app did not download. Check your connection and try again.");
				else document.body.insertAdjacentHTML("beforeend", "<p style=\"position:fixed;inset:auto 16px 16px;z-index:99;padding:12px 14px;border-radius:12px;background:#141a45;color:#f2f1ff\">Lookout did not start. Reload this page.</p>");
			}
		})();
	});
}
main();
